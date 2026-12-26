// SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
// Translated from the Swift project's lib/Demangling/Demangler.cpp (see
// LICENSE-SWIFT at the crate root); the structure and names follow it, so
// that the two can be compared function by function.

//! Substitutions: the names a mangling has had, and the standard library's
//! types.

use super::*;

impl Demangler<'_, '_> {
    pub(super) fn demangle_multi_substitutions(&mut self) -> N {
        let mut repeat_count: i32 = -1;
        loop {
            let c = self.next_char();
            if c == 0 {
                return None;
            }
            if is_lower_letter(c) {
                let nd = self.push_multi_substitutions(repeat_count, usize::from(c - b'a'))?;
                self.push_node(nd);
                repeat_count = -1;
                continue;
            }
            if is_upper_letter(c) {
                return self.push_multi_substitutions(repeat_count, usize::from(c - b'A'));
            }
            if c == b'_' {
                let idx = (repeat_count as u32).wrapping_add(27) as usize;
                return self.substitutions.get(idx).copied();
            }
            self.push_back();
            repeat_count = self.demangle_natural();
            if repeat_count < 0 {
                return None;
            }
        }
    }

    fn push_multi_substitutions(&mut self, repeat_count: i32, idx: usize) -> N {
        let &nd = self.substitutions.get(idx)?;
        if repeat_count > MAX_REPEAT_COUNT {
            return None;
        }
        let mut r = repeat_count;
        while r > 1 {
            self.push_node(nd);
            r -= 1;
        }
        Some(nd)
    }

    pub(super) fn create_swift_type(&mut self, kind: Kind, name: &str) -> N {
        let m = self.create_text(Kind::Module, STDLIB_NAME);
        let i = self.create_text(Kind::Identifier, name);
        let n = self.create_with_children(kind, &[m, i]);
        self.create_type(n)
    }

    pub(super) fn demangle_standard_substitution(&mut self) -> N {
        match self.next_char() {
            b'o' => self.create_text(Kind::Module, MANGLING_MODULE_OBJC),
            b'C' => self.create_text(Kind::Module, MANGLING_MODULE_CLANG_IMPORTER),
            b'g' => {
                let opt = self.create_swift_type(Kind::Enum, "Optional");
                let t = self.pop_kind(Kind::Type);
                let list = self.create_with_child(Kind::TypeList, t);
                let bge = self.create_with_children(Kind::BoundGenericEnum, &[opt, list]);
                let ty = self.create_type(bge);
                self.add_substitution(ty);
                ty
            }
            _ => {
                self.push_back();
                let repeat_count = self.demangle_natural();
                if repeat_count > MAX_REPEAT_COUNT {
                    return None;
                }
                let second = self.next_if(b'c');
                let c = self.next_char();
                let nd = self.create_standard_substitution(c, second)?;
                let mut r = repeat_count;
                while r > 1 {
                    self.push_node(nd);
                    r -= 1;
                }
                Some(nd)
            }
        }
    }

    fn create_standard_substitution(&mut self, subst: u8, second_level: bool) -> N {
        let (kind, name) = if second_level {
            standard_type_concurrency(subst)?
        } else {
            standard_type(subst)?
        };
        self.create_swift_type(kind, name)
    }
}

fn standard_type(c: u8) -> Option<(Kind, &'static str)> {
    use Kind::{Enum, Protocol, Structure};
    Some(match c {
        b'A' => (Structure, "AutoreleasingUnsafeMutablePointer"),
        b'a' => (Structure, "Array"),
        b'b' => (Structure, "Bool"),
        b'D' => (Structure, "Dictionary"),
        b'd' => (Structure, "Double"),
        b'f' => (Structure, "Float"),
        b'h' => (Structure, "Set"),
        b'I' => (Structure, "DefaultIndices"),
        b'i' => (Structure, "Int"),
        b'J' => (Structure, "Character"),
        b'N' => (Structure, "ClosedRange"),
        b'n' => (Structure, "Range"),
        b'O' => (Structure, "ObjectIdentifier"),
        b'P' => (Structure, "UnsafePointer"),
        b'p' => (Structure, "UnsafeMutablePointer"),
        b'R' => (Structure, "UnsafeBufferPointer"),
        b'r' => (Structure, "UnsafeMutableBufferPointer"),
        b'S' => (Structure, "String"),
        b's' => (Structure, "Substring"),
        b'u' => (Structure, "UInt"),
        b'V' => (Structure, "UnsafeRawPointer"),
        b'v' => (Structure, "UnsafeMutableRawPointer"),
        b'W' => (Structure, "UnsafeRawBufferPointer"),
        b'w' => (Structure, "UnsafeMutableRawBufferPointer"),
        b'q' => (Enum, "Optional"),
        b'B' => (Protocol, "BinaryFloatingPoint"),
        b'E' => (Protocol, "Encodable"),
        b'e' => (Protocol, "Decodable"),
        b'F' => (Protocol, "FloatingPoint"),
        b'G' => (Protocol, "RandomNumberGenerator"),
        b'H' => (Protocol, "Hashable"),
        b'j' => (Protocol, "Numeric"),
        b'K' => (Protocol, "BidirectionalCollection"),
        b'k' => (Protocol, "RandomAccessCollection"),
        b'L' => (Protocol, "Comparable"),
        b'l' => (Protocol, "Collection"),
        b'M' => (Protocol, "MutableCollection"),
        b'm' => (Protocol, "RangeReplaceableCollection"),
        b'Q' => (Protocol, "Equatable"),
        b'T' => (Protocol, "Sequence"),
        b't' => (Protocol, "IteratorProtocol"),
        b'U' => (Protocol, "UnsignedInteger"),
        b'X' => (Protocol, "RangeExpression"),
        b'x' => (Protocol, "Strideable"),
        b'Y' => (Protocol, "RawRepresentable"),
        b'y' => (Protocol, "StringProtocol"),
        b'Z' => (Protocol, "SignedInteger"),
        b'z' => (Protocol, "BinaryInteger"),
        _ => return None,
    })
}

fn standard_type_concurrency(c: u8) -> Option<(Kind, &'static str)> {
    use Kind::{Class, Protocol, Structure};
    Some(match c {
        b'A' => (Protocol, "Actor"),
        b'C' => (Structure, "CheckedContinuation"),
        b'c' => (Structure, "UnsafeContinuation"),
        b'E' => (Structure, "CancellationError"),
        b'e' => (Structure, "UnownedSerialExecutor"),
        b'F' => (Protocol, "Executor"),
        b'f' => (Protocol, "SerialExecutor"),
        b'G' => (Structure, "TaskGroup"),
        b'g' => (Structure, "ThrowingTaskGroup"),
        b'h' => (Protocol, "TaskExecutor"),
        b'I' => (Protocol, "AsyncIteratorProtocol"),
        b'i' => (Protocol, "AsyncSequence"),
        b'J' => (Structure, "UnownedJob"),
        b'M' => (Class, "MainActor"),
        b'P' => (Structure, "TaskPriority"),
        b'S' => (Structure, "AsyncStream"),
        b's' => (Structure, "AsyncThrowingStream"),
        b'T' => (Structure, "Task"),
        b't' => (Structure, "UnsafeCurrentTask"),
        _ => return None,
    })
}
