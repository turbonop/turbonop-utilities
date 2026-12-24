//! Constants.

use alloc::string::String;
use alloc::vec::Vec;

use turbonop_llvm_bitcode::tables::*;
use turbonop_llvm_module::{Constant, ConstantKind, Opcode, Type, ValueRef};

use super::Writer;
use super::attribute::{plain_integer, sign_rotated};
use super::number::{float, wide_integer};

impl<'t> Writer<'t, '_, '_> {
    /// Writes constant `c`, without its type.
    pub(super) fn constant(&mut self, c: &'t Constant) {
        self.deeper(|w| w.write_constant(c));
    }

    /// A scalar of type `ty`, from its record's words: an integer or a
    /// floating-point value.
    fn scalar(&self, ty: u32, words: &[u64]) -> Option<String> {
        let first = words.first().copied().unwrap_or(0);
        match self.find_type(ty)? {
            Type::Integer(w) => Some(plain_integer(first, *w)),
            // (No byte is `true`.)
            Type::Byte(w) => Some(plain_integer(first, (*w).max(2))),
            t => float(t, words),
        }
    }

    /// `value`, or `splat (type value)` where the constant is of a vector.
    fn splat(&mut self, ty: u32, value: impl FnOnce(&mut Self, u32)) {
        if let Some(Type::Vector { element, .. }) = self.find_type(ty) {
            self.out.push("splat (");
            self.ty(*element);
            self.out.push(" ");
            value(self, *element);
            self.out.push(")");
        } else {
            value(self, ty);
        }
    }

    fn zero(&mut self, ty: u32) {
        match self.find_type(ty) {
            Some(Type::Integer(_) | Type::Byte(_)) => {
                let zero = self.scalar(ty, &[0]).unwrap_or_default();
                self.out.push(&zero);
            }
            Some(Type::Pointer { .. }) => self.out.push("null"),
            Some(Type::Token) => self.out.push("none"),
            Some(Type::Vector { element, .. })
                if matches!(self.find_type(*element), Some(Type::Pointer { .. })) =>
            {
                self.splat(ty, |w, _| w.out.push("null"));
            }
            Some(t) => {
                let zero = float(t, &[0, 0]);
                self.out.push(zero.as_deref().unwrap_or("zeroinitializer"));
            }
            None => self.out.push("zeroinitializer"),
        }
    }

    fn write_constant(&mut self, c: &'t Constant) {
        use ConstantKind as K;
        match &c.kind {
            K::Null => self.zero(c.ty),
            K::Undef => self.out.push("undef"),
            K::Poison => self.out.push("poison"),
            K::Integer(v) | K::Byte(v) => self.splat(c.ty, |w, ty| {
                let s = w.scalar(ty, &[v.cast_unsigned()]);
                w.out.push(s.as_deref().unwrap_or("<badref>"));
            }),
            K::WideInteger(words) | K::WideByte(words) => self.splat(c.ty, |w, ty| {
                let words: Vec<u64> = words
                    .iter()
                    .map(|&v| sign_rotated(v).cast_unsigned())
                    .collect();
                let width = match w.find_type(ty) {
                    Some(Type::Integer(n) | Type::Byte(n)) => u64::from(*n),
                    _ => words.len() as u64 * 64,
                };
                w.out.push(&wide_integer(&words, width));
            }),
            K::Float(words) => self.splat(c.ty, |w, ty| {
                let s = w.scalar(ty, words);
                w.out.push(s.as_deref().unwrap_or("<badref>"));
            }),
            K::String(s) => {
                self.out.push("c");
                self.out.quoted(s);
            }
            K::CString(s) => {
                self.out.push("c\"");
                self.out.escaped(s);
                self.out.push("\\00\"");
            }
            K::Data(words) => self.data(c.ty, words),
            K::Aggregate(elements) => self.aggregate(c.ty, elements),
            K::BlockAddress { function, block } => {
                self.out.push("blockaddress(");
                self.value(*function);
                self.out.push(", ");
                let text = self.text;
                let name = match self.module().value(*function) {
                    Some(ValueRef::Function(f)) => text
                        .blocks
                        .get(&f)
                        .and_then(|b| b.get(usize::try_from(*block).ok()?)),
                    _ => None,
                };
                self.out.push(name.map_or("<badref>", String::as_str));
                self.out.push(")");
            }
            K::DsoLocalEquivalent(v) => {
                self.out.push("dso_local_equivalent ");
                self.value(*v);
            }
            K::NoCfi(v) => {
                self.out.push("no_cfi ");
                self.value(*v);
            }
            K::PtrAuth(operands) => self.pointer_authentication(operands),
            K::InlineAsm {
                flags,
                asm,
                constraints,
                ..
            } => {
                self.out.push("asm ");
                for (bit, name) in [
                    (0, "sideeffect "),
                    (1, "alignstack "),
                    (2, "inteldialect "),
                    (3, "unwind "),
                ] {
                    if flags >> bit & 1 != 0 {
                        self.out.push(name);
                    }
                }
                self.out.quoted(asm);
                self.out.push(", ");
                self.out.quoted(constraints);
            }
            _ => self.expression(c),
        }
    }

    /// An array's or vector's integers or floating-point values.
    fn data(&mut self, ty: u32, words: &[u64]) {
        let (element, vector) = match self.find_type(ty) {
            Some(Type::Array { element, .. }) => (*element, false),
            Some(Type::Vector { element, .. }) => (*element, true),
            _ => {
                self.out.push("<badref>");
                return;
            }
        };
        if !vector
            && matches!(
                self.find_type(element),
                Some(Type::Integer(8) | Type::Byte(8))
            )
        {
            let bytes: Vec<u8> = words.iter().map(|w| w.to_le_bytes()[0]).collect();
            self.out.push("c");
            self.out.quoted(&bytes);
            return;
        }
        let value = |w: &mut Self, v: u64| {
            w.ty(element);
            w.out.push(" ");
            let s = w.scalar(element, &[v]);
            w.out.push(s.as_deref().unwrap_or("<badref>"));
        };
        if vector
            && let Some(&first) = words.first()
            && words.iter().all(|&w| w == first)
        {
            self.out.push("splat (");
            value(self, first);
            self.out.push(")");
            return;
        }
        self.out.push(if vector { "<" } else { "[" });
        self.list(words, ", ", |w, &v| value(w, v));
        self.out.push(if vector { ">" } else { "]" });
    }

    /// Whether value `v` is an integer or a floating-point number.
    fn is_number(&self, v: u32) -> bool {
        self.constant_of(v).is_some_and(|c| {
            matches!(
                c.kind,
                ConstantKind::Integer(_)
                    | ConstantKind::WideInteger(_)
                    | ConstantKind::Byte(_)
                    | ConstantKind::WideByte(_)
                    | ConstantKind::Float(_)
            )
        })
    }

    /// The number a shuffle of vector `v` by `mask` has in every element:
    /// how a scalable vector says it, its first element's shuffled to all.
    fn splatted(&self, v: u32, mask: u32) -> Option<u32> {
        let kind = |v: u32| self.constant_of(v).map(|c| &c.kind);
        let is_zero =
            |v: u32| matches!(kind(v), Some(ConstantKind::Null | ConstantKind::Integer(0)));
        match kind(v)? {
            ConstantKind::InsertElement([_, element, index])
                if is_zero(mask) && is_zero(*index) && self.is_number(*element) =>
            {
                Some(*element)
            }
            _ => None,
        }
    }

    fn aggregate(&mut self, ty: u32, elements: &[u32]) {
        let (open, close) = match self.find_type(ty) {
            Some(Type::Struct { packed, .. }) => match (packed, elements.is_empty()) {
                (false, false) => ("{ ", " }"),
                (true, false) => ("<{ ", " }>"),
                (false, true) => ("{", "}"),
                (true, true) => ("<{", "}>"),
            },
            Some(Type::Vector { .. }) => {
                if let Some(&first) = elements.first()
                    && elements.iter().all(|&e| e == first)
                    && self.is_number(first)
                {
                    self.out.push("splat (");
                    self.typed_value(first);
                    self.out.push(")");
                    return;
                }
                ("<", ">")
            }
            _ => ("[", "]"),
        };
        self.out.push(open);
        self.list(elements, ", ", |w, &e| w.typed_value(e));
        self.out.push(close);
    }

    /// `ptrauth (ptr @f, i32 0, i64 1)`: what isn't zero at its end left out.
    fn pointer_authentication(&mut self, operands: &[u32]) {
        let is_zero = |v: u32| {
            self.constant_of(v)
                .is_some_and(|c| matches!(c.kind, ConstantKind::Null | ConstantKind::Integer(0)))
        };
        let written = operands
            .iter()
            .rposition(|&v| !is_zero(v))
            .map_or(2, |i| (i + 1).max(2))
            .min(operands.len());
        self.out.push("ptrauth (");
        self.list(&operands[..written], ", ", |w, &v| w.typed_value(v));
        self.out.push(")");
    }

    fn expression(&mut self, c: &'t Constant) {
        use ConstantKind as K;
        match &c.kind {
            K::UnaryOp { operand, .. } => {
                self.out.push("fneg (");
                self.typed_value(*operand);
            }
            K::BinaryOp {
                op,
                lhs,
                rhs,
                flags,
            } => {
                let fp = self.is_floating_point(c.ty);
                let opcode = Opcode::binary(u64::from(*op), fp)
                    .unwrap_or(Opcode::Invalid(CST_CODE_CE_BINOP));
                self.out.push(opcode.name());
                self.operator_flags(opcode, *flags);
                self.out.push(" (");
                self.typed_value(*lhs);
                self.out.push(", ");
                self.typed_value(*rhs);
            }
            K::Cast { op, operand, .. } => {
                let opcode =
                    Opcode::cast(u64::from(*op)).unwrap_or(Opcode::Invalid(CST_CODE_CE_CAST));
                self.out.push(opcode.name());
                self.out.push(" (");
                self.typed_value(*operand);
                self.out.push(" to ");
                self.ty(c.ty);
            }
            K::GetElementPtr {
                source_type,
                flags,
                in_range,
                operands,
            } => {
                self.out.push("getelementptr");
                self.pointer_flags(*flags);
                if let Some((width, words)) = in_range {
                    self.out.push(" inrange(");
                    self.range(*width, &mut words.as_slice());
                    self.out.push(")");
                }
                self.out.push(" (");
                if let Some(t) = source_type {
                    self.ty(*t);
                    self.out.push(", ");
                }
                self.list(operands, ", ", |w, &v| w.typed_value(v));
            }
            K::Select(v) => {
                self.out.push("select (");
                self.list(v, ", ", |w, &v| w.typed_value(v));
            }
            K::ExtractElement(v) => {
                self.out.push("extractelement (");
                self.list(v, ", ", |w, &v| w.typed_value(v));
            }
            K::InsertElement(v) => {
                self.out.push("insertelement (");
                self.list(v, ", ", |w, &v| w.typed_value(v));
            }
            K::ShuffleVector([a, _, mask]) if self.splatted(*a, *mask).is_some() => {
                self.out.push("splat (");
                if let Some(v) = self.splatted(*a, *mask) {
                    self.typed_value(v);
                }
            }
            K::ShuffleVector([a, b, mask]) => {
                self.out.push("shufflevector (");
                self.typed_value(*a);
                self.out.push(", ");
                self.typed_value(*b);
                self.shuffle_mask(*mask);
            }
            K::Compare {
                predicate,
                lhs,
                rhs,
            } => {
                let name = if *predicate < 32 { "fcmp " } else { "icmp " };
                self.out.push(name);
                self.predicate(*predicate);
                self.out.push(" (");
                self.typed_value(*lhs);
                self.out.push(", ");
                self.typed_value(*rhs);
            }
            _ => self.out.push("<badref> ("),
        }
        self.out.push(")");
    }

    /// `, <4 x i32> <i32 0, i32 poison>`: a shuffle's mask.
    pub(super) fn shuffle_mask(&mut self, mask: u32) {
        self.out.push(", ");
        // The mask is always of i32, whatever the constant is of.
        let shape = self.value_type(mask).and_then(|t| self.find_type(t));
        let Some(Type::Vector { len, scalable, .. }) = shape else {
            self.typed_value(mask);
            return;
        };
        let vscale = if *scalable { "vscale x " } else { "" };
        self.out.format(format_args!("<{vscale}{len} x i32> "));
        let Some(c) = self.constant_of(mask) else {
            self.value(mask);
            return;
        };
        let elements: Vec<Option<i64>> = match &c.kind {
            ConstantKind::Null => {
                self.out.push("zeroinitializer");
                return;
            }
            ConstantKind::Undef | ConstantKind::Poison => {
                self.out.push("poison");
                return;
            }
            ConstantKind::Data(words) => words
                .iter()
                .map(|&w| Some(super::number::integer(w, 32)))
                .collect(),
            ConstantKind::Aggregate(v) => v
                .iter()
                .map(|&e| match self.constant_of(e)?.kind {
                    ConstantKind::Integer(i) => Some(i),
                    ConstantKind::Null => Some(0),
                    _ => None,
                })
                .collect(),
            _ => {
                self.value(mask);
                return;
            }
        };
        if elements.iter().all(|e| *e == Some(0)) {
            self.out.push("zeroinitializer");
        } else if elements.iter().all(Option::is_none) {
            self.out.push("poison");
        } else {
            self.out.push("<");
            self.list(elements, ", ", |w, e| match e {
                Some(i) => w.out.format(format_args!("i32 {i}")),
                None => w.out.push("i32 poison"),
            });
            self.out.push(">");
        }
    }

    /// Whether type `id` is of floating-point values.
    pub(super) fn is_floating_point(&self, id: u32) -> bool {
        let scalar = match self.find_type(id) {
            Some(Type::Vector { element, .. }) => *element,
            _ => id,
        };
        matches!(
            self.find_type(scalar),
            Some(
                Type::Half
                    | Type::BFloat
                    | Type::Float
                    | Type::Double
                    | Type::X86Fp80
                    | Type::Fp128
                    | Type::PpcFp128
            )
        )
    }
}
