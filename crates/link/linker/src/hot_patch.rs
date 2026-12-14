//! Room before each function for a jump to its replacement
//! (`/FUNCTIONPADMIN`), and the images that say they have it
//! (`/HOTPATCHCOMPATIBLE`).

use crate::config::Config;
use crate::diagnostic::{Code, Diagnostic};

/// The bytes before each function that a hot patch's jump takes on x64
/// (`jmp [rip+n]`) and on x86 (`jmp n`): what `/FUNCTIONPADMIN` leaves
/// without a number.
const X64_JUMP: u32 = 6;
const X86_JUMP: u32 = 5;

/// The bytes `/FUNCTIONPADMIN` leaves before each function (0 without it).
pub(crate) fn padding(c: &Config) -> u32 {
    match c.function_pad_min {
        None => 0,
        Some(0) if c.target_machine().is_64() => X64_JUMP,
        Some(0) => X86_JUMP,
        Some(n) => n,
    }
}

/// LNK1367, if the image is to be hot patch compatible without the room a
/// patch takes. (ARM64's patches take none, and `/FUNCTIONPADMIN` there needs
/// its number: LNK1146.)
pub(crate) fn refused(c: &Config) -> Option<Diagnostic> {
    let machine = c.target_machine();
    if machine.is_arm64() && c.function_pad_min == Some(0) {
        return Some(Diagnostic::error(
            Code::MISSING_VALUE,
            "'/FUNCTIONPADMIN' needs a number of bytes for ARM64",
        ));
    }
    let least = if machine.is_x86() {
        X86_JUMP
    } else if machine == crate::config::Machine::X64 {
        X64_JUMP
    } else {
        return None;
    };
    (c.hot_patch_compatible && padding(c) < least).then(|| {
        Diagnostic::error(
            Code::HOT_PATCH_NEEDS_PADDING,
            format!("'/HOTPATCHCOMPATIBLE' needs '/FUNCTIONPADMIN:{least}' or more"),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Machine;

    /// The least padding a hot patch compatible image has: measured against
    /// link.exe 14.52 (ARM64 takes any).
    #[test]
    fn a_hot_patch_needs_room() {
        let refuses = |machine, pad| {
            let mut c = Config::default();
            (c.machine, c.function_pad_min) = (Some(machine), pad);
            assert!(refused(&c).is_none());
            c.hot_patch_compatible = true;
            refused(&c).is_some()
        };
        for (machine, pad, want) in [
            (Machine::X64, None, true),
            (Machine::X64, Some(5), true),
            (Machine::X64, Some(6), false),
            (Machine::X64, Some(0), false),
            (Machine::X86, None, true),
            (Machine::X86, Some(4), true),
            (Machine::X86, Some(5), false),
            (Machine::X86, Some(0), false),
            (Machine::Arm64, None, false),
            (Machine::Arm64, Some(4), false),
        ] {
            assert_eq!(refuses(machine, pad), want, "{machine:?} {pad:?}");
        }
        // (ARM64 has no padding of its own: `/FUNCTIONPADMIN` without a number
        // is refused.)
        let mut c = Config::default();
        (c.machine, c.function_pad_min) = (Some(Machine::Arm64), Some(0));
        assert_eq!(refused(&c).map(|e| e.number()), Some(1146));
    }
}
