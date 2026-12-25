//! Instructions, from their records: the operands the body has decoded, and
//! the flags, predicates, alignments, orderings, and indices it hasn't.

use alloc::vec::Vec;
use std::collections::HashMap;

use turbonop_llvm_bitcode::bitstream::low32;
use turbonop_llvm_bitcode::tables::*;
use turbonop_llvm_module::{
    ConstantKind, FunctionBody, FunctionRecords, Instruction, Module, Opcode, Operand, Record, Type,
};

use super::Writer;
use super::attribute::Attributes;
use super::numbering::Locations;

/// What a body's instructions need of its records, by instruction.
pub(super) struct Details<'r> {
    /// Each instruction's record.
    instructions: HashMap<u32, &'r Record>,
    /// The debug records before each instruction.
    debug: HashMap<u32, Vec<&'r Record>>,
    /// The operand bundles of each call: their tags, and how many operands.
    bundles: HashMap<u32, Vec<(u32, usize)>>,
    /// Each call's attribute list.
    attributes: HashMap<u32, u64>,
    /// Each instruction's metadata attachments: kind and node.
    attachments: HashMap<u32, Vec<(u32, u32)>>,
}

impl<'r> Details<'r> {
    pub(super) fn new(
        module: &Module<'_>,
        body: &FunctionBody<'_>,
        records: &'r FunctionRecords,
    ) -> Self {
        let mut d = Self {
            instructions: HashMap::new(),
            debug: HashMap::new(),
            bundles: HashMap::new(),
            attributes: body
                .calls
                .iter()
                .map(|c| (c.instruction, c.attributes))
                .collect(),
            attachments: HashMap::new(),
        };
        for (i, kind, node) in &body.instruction_attachments {
            d.attachments.entry(*i).or_default().push((*kind, *node));
        }
        // Debug records follow the instruction they're written before.
        let mut last = None;
        let mut bundles = Vec::new();
        for r in &records.records {
            if let Some(i) = r.instruction {
                d.instructions.insert(i, r);
                last = Some(i);
                if !bundles.is_empty() {
                    d.bundles.insert(i, core::mem::take(&mut bundles));
                }
                continue;
            }
            match r.code {
                FUNC_CODE_OPERAND_BUNDLE => {
                    bundles.push(bundle(module, records.ops(r), r.next));
                }
                FUNC_CODE_DEBUG_RECORD_VALUE
                | FUNC_CODE_DEBUG_RECORD_DECLARE
                | FUNC_CODE_DEBUG_RECORD_DECLARE_VALUE
                | FUNC_CODE_DEBUG_RECORD_ASSIGN
                | FUNC_CODE_DEBUG_RECORD_VALUE_SIMPLE
                | FUNC_CODE_DEBUG_RECORD_LABEL => {
                    if let Some(i) = last {
                        d.debug.entry(i).or_default().push(r);
                    }
                }
                _ => {}
            }
        }
        d
    }

    /// The debug records before instruction `i`.
    pub(super) fn debug_records(&self, i: u32) -> &[&'r Record] {
        self.debug.get(&i).map_or(&[], Vec::as_slice)
    }
}

/// An operand bundle's tag, and how many operands it has.
fn bundle(module: &Module<'_>, ops: &[u64], next: u32) -> (u32, usize) {
    let tag = low32(ops.first().copied().unwrap_or(0));
    let mut slot = 1;
    let mut n = 0;
    while let Some(&raw) = ops.get(slot) {
        if low32(raw) == OB_METADATA {
            slot += 2;
        } else {
            skip_value(module, ops, &mut slot, next);
        }
        n += 1;
    }
    (tag, n)
}

/// Goes past a value, and its type if it's a value to come.
fn skip_value(module: &Module<'_>, ops: &[u64], slot: &mut usize, next: u32) {
    let Some(&raw) = ops.get(*slot) else { return };
    let v = if module.version >= 1 {
        next.wrapping_sub(low32(raw))
    } else {
        low32(raw)
    };
    *slot += if v < next { 1 } else { 2 };
}

/// An alignment's exponent plus one, as bytes.
fn alignment(v: u64) -> Option<u64> {
    1u64.checked_shl(low32(v).checked_sub(1)?)
}

/// The fields of `ops` after its first `values` values, any beyond its end 0.
fn after(module: &Module<'_>, ops: &[u64], next: u32, values: usize) -> impl Fn(usize) -> u64 {
    let mut slot = 0;
    for _ in 0..values {
        skip_value(module, ops, &mut slot, next);
    }
    let rest = ops.get(slot..).unwrap_or(&[]);
    move |i| rest.get(i).copied().unwrap_or(0)
}

/// An instruction being written: its record's fields, and the next
/// instruction's value ID.
#[derive(Clone, Copy)]
struct Fields<'o> {
    instruction: &'o Instruction,
    operands: &'o [Operand],
    ops: &'o [u64],
    next: u32,
}

impl<'d> Writer<'_, '_, 'd> {
    /// Writes instruction `n` of `body`.
    pub(super) fn instruction(
        &mut self,
        body: &FunctionBody<'d>,
        n: u32,
        records: &FunctionRecords,
        details: &Details<'_>,
        locations: Option<&Locations>,
    ) {
        let Some(i) = body.instructions.get(n as usize) else {
            return;
        };
        let record = details.instructions.get(&n);
        self.out.push("  ");
        if let Some(v) = i.value {
            self.value(v);
            self.out.push(" = ");
        }
        let f = Fields {
            instruction: i,
            operands: body.operands_of(i),
            ops: record.map_or(&[][..], |r| records.ops(r)),
            next: record.map_or(0, |r| r.next),
        };
        if i.opcode.is_call() {
            self.call(n, f, details);
        } else {
            self.not_a_call(f);
        }
        if self.text.by_name() {
            self.named_attachments(details.attachments.get(&n).map_or(&[], Vec::as_slice));
            return;
        }
        let mut attachments = Vec::new();
        if let Some(l) = locations.and_then(|l| l.of_instruction(n)) {
            attachments.push((0, l));
        }
        if let Some(a) = details.attachments.get(&n) {
            attachments.extend_from_slice(a);
        }
        self.attachments(&attachments, ", ");
    }

    fn not_a_call(&mut self, f: Fields<'_>) {
        let (i, operands, ops) = (f.instruction, f.operands, f.ops);
        match i.opcode {
            Opcode::Load | Opcode::Store => self.load_or_store(f),
            Opcode::AtomicCmpXchg | Opcode::AtomicRmw => self.exchange(f),
            Opcode::Fence => {
                self.out.push("fence");
                let field = after(self.module(), ops, 0, 0);
                self.atomic(field(0), field(1));
            }
            Opcode::Alloca => self.alloca(i.ty, i.named_type, operands, ops),
            Opcode::Ret if operands.is_empty() => self.out.push("ret void"),
            Opcode::Br => {
                self.out.push("br ");
                let condition = operands.iter().find(|o| matches!(o, Operand::Value(_)));
                let blocks = operands.iter().filter(|o| matches!(o, Operand::Block(_)));
                self.list(condition.into_iter().chain(blocks), ", ", |w, o| {
                    w.typed_operand(*o);
                });
            }
            Opcode::Switch => self.switch(operands),
            Opcode::IndirectBr => {
                self.out.push("indirectbr ");
                self.list(operands.iter().take(1), "", |w, o| w.typed_operand(*o));
                self.out.push(", [");
                self.list(operands.iter().skip(1), ", ", |w, o| w.typed_operand(*o));
                self.out.push("]");
            }
            Opcode::Phi => {
                self.out.push("phi");
                if ops.len().is_multiple_of(2) {
                    self.fast_math(ops.last().copied().unwrap_or(0));
                }
                self.out.push(" ");
                self.result_type(i);
                self.out.push(" ");
                self.list(operands.chunks(2), ", ", |w, pair| {
                    w.out.push("[ ");
                    w.list(pair, ", ", |w, o| w.operand(*o));
                    w.out.push(" ]");
                });
            }
            Opcode::ExtractValue | Opcode::InsertValue => {
                self.out.push(i.opcode.name());
                self.out.push(" ");
                self.list(operands, ", ", |w, o| w.typed_operand(*o));
                let mut slot = 0;
                for _ in operands {
                    skip_value(self.module(), ops, &mut slot, f.next);
                }
                for v in ops.get(slot..).unwrap_or(&[]) {
                    self.out.format(format_args!(", {v}"));
                }
            }
            Opcode::LandingPad => self.landing_pad(f),
            Opcode::CatchSwitch | Opcode::CatchPad | Opcode::CleanupPad => self.pad(f),
            Opcode::CatchRet => {
                self.out.push("catchret from ");
                self.list(operands.iter().take(1), "", |w, o| w.operand(*o));
                self.out.push(" to ");
                self.list(operands.iter().skip(1), ", ", |w, o| w.typed_operand(*o));
            }
            Opcode::CleanupRet => {
                self.out.push("cleanupret from ");
                self.list(operands.iter().take(1), "", |w, o| w.operand(*o));
                self.out.push(" unwind ");
                match operands.get(1) {
                    Some(o) => self.typed_operand(*o),
                    None => self.out.push("to caller"),
                }
            }
            _ => self.plain(f),
        }
    }

    /// An operand: a value, a block, or metadata, without its type.
    fn operand(&mut self, o: Operand) {
        match o {
            Operand::Value(v) => self.value(v),
            Operand::Block(b) => self.block(b),
            Operand::Metadata(m) => self.metadata_value(m),
        }
    }

    /// An operand with its type.
    fn typed_operand(&mut self, o: Operand) {
        match o {
            Operand::Value(v) => self.typed_value(v),
            Operand::Block(b) => self.label_operand(b),
            Operand::Metadata(m) => {
                self.out.push("metadata ");
                self.metadata_value(m);
            }
        }
    }

    fn operand_type(&self, o: Operand) -> Option<u32> {
        match o {
            Operand::Value(v) => self.value_type(v),
            _ => None,
        }
    }

    fn result_type(&mut self, i: &Instruction) {
        match i.ty {
            Some(t) => self.ty(t),
            None => self.out.push("<unknown type>"),
        }
    }

    /// An operator, a cast, a comparison, or the like: its opcode, flags,
    /// and operands, whose types are written once if they're one.
    fn plain(&mut self, f: Fields<'_>) {
        let (i, module) = (f.instruction, self.module());
        self.out.push(i.opcode.name());
        let mut operands = f.operands.to_vec();
        match i.opcode {
            Opcode::FNeg => {
                self.fast_math(after(module, f.ops, f.next, 1)(1));
            }
            Opcode::ICmp | Opcode::FCmp => {
                // (The second operand has no type.)
                let mut slot = 0;
                skip_value(module, f.ops, &mut slot, f.next);
                let field = |i: usize| f.ops.get(slot + i).copied().unwrap_or(0);
                if i.opcode == Opcode::FCmp {
                    self.fast_math(field(2));
                } else if field(2) >> ICMP_SAME_SIGN & 1 != 0 {
                    self.out.push(" samesign");
                }
                self.out.push(" ");
                self.predicate(field(1));
            }
            Opcode::Select => {
                // Its record has the condition last.
                operands.rotate_right(1);
                if f.instruction.code == FUNC_CODE_INST_VSELECT {
                    let mut slot = 0;
                    skip_value(module, f.ops, &mut slot, f.next);
                    slot += 1;
                    skip_value(module, f.ops, &mut slot, f.next);
                    self.fast_math(f.ops.get(slot).copied().unwrap_or(0));
                }
            }
            Opcode::GetElementPtr => {
                let flags = match i.code {
                    FUNC_CODE_INST_GEP => f.ops.first().copied().unwrap_or(0),
                    FUNC_CODE_INST_INBOUNDS_GEP_OLD => 1 << GEP_INBOUNDS,
                    _ => 0,
                };
                self.pointer_flags(flags);
                if i.code == FUNC_CODE_INST_GEP {
                    self.out.push(" ");
                    self.ty(i.named_type.unwrap_or(0));
                    self.out.push(",");
                }
            }
            Opcode::VaArg => {
                self.out.push(" ");
                self.list(&operands, ", ", |w, o| w.typed_operand(*o));
                self.out.push(", ");
                self.result_type(i);
                return;
            }
            Opcode::BitExtract => {
                self.out.push(" ");
                self.result_type(i);
                self.out.push(",");
            }
            Opcode::ShuffleVector => {
                self.out.push(" ");
                self.list(operands.iter().take(2), ", ", |w, o| w.typed_operand(*o));
                if let Some(Operand::Value(mask)) = operands.get(2) {
                    self.shuffle_mask(*mask);
                }
                return;
            }
            _ if i.code == FUNC_CODE_INST_CAST => {
                let field = after(module, f.ops, f.next, 1);
                self.cast_flags(i.opcode, field(2));
                self.out.push(" ");
                self.list(&operands, ", ", |w, o| w.typed_operand(*o));
                self.out.push(" to ");
                self.result_type(i);
                return;
            }
            _ if i.code == FUNC_CODE_INST_BINOP => {
                let mut slot = 0;
                skip_value(module, f.ops, &mut slot, f.next);
                self.operator_flags(i.opcode, f.ops.get(slot + 2).copied().unwrap_or(0));
            }
            _ => {}
        }
        if operands.is_empty() {
            return;
        }
        self.out.push(" ");
        let first = self.operand_type(operands[0]);
        let alike = !matches!(i.opcode, Opcode::Select | Opcode::Ret)
            && operands
                .iter()
                .all(|&o| self.same_type(self.operand_type(o), first));
        if alike && let Some(t) = first {
            self.ty(t);
            self.out.push(" ");
            self.list(&operands, ", ", |w, o| w.operand(*o));
        } else {
            self.list(&operands, ", ", |w, o| w.typed_operand(*o));
        }
    }

    /// Fast-math flags.
    fn fast_math(&mut self, flags: u64) {
        const FLAGS: [(u32, &str); 7] = [
            (AllowReassoc, " reassoc"),
            (NoNaNs, " nnan"),
            (NoInfs, " ninf"),
            (NoSignedZeros, " nsz"),
            (AllowReciprocal, " arcp"),
            (AllowContract, " contract"),
            (ApproxFunc, " afn"),
        ];
        let set = |bit: u32| flags & u64::from(bit) != 0;
        if set(UnsafeAlgebra) || FLAGS.iter().all(|(bit, _)| set(*bit)) {
            self.out.push(" fast");
            return;
        }
        for (bit, name) in FLAGS {
            if set(bit) {
                self.out.push(name);
            }
        }
    }

    /// A binary operator's flags.
    pub(super) fn operator_flags(&mut self, opcode: Opcode, flags: u64) {
        let set = |bit: u32| flags >> bit & 1 != 0;
        match opcode {
            Opcode::Add | Opcode::Sub | Opcode::Mul | Opcode::Shl => {
                if set(OBO_NO_UNSIGNED_WRAP) {
                    self.out.push(" nuw");
                }
                if set(OBO_NO_SIGNED_WRAP) {
                    self.out.push(" nsw");
                }
            }
            Opcode::UDiv | Opcode::SDiv | Opcode::LShr | Opcode::AShr if set(PEO_EXACT) => {
                self.out.push(" exact");
            }
            Opcode::Or if set(PDI_DISJOINT) => self.out.push(" disjoint"),
            Opcode::FAdd | Opcode::FSub | Opcode::FMul | Opcode::FDiv | Opcode::FRem => {
                self.fast_math(flags);
            }
            _ => {}
        }
    }

    fn cast_flags(&mut self, opcode: Opcode, flags: u64) {
        let set = |bit: u32| flags >> bit & 1 != 0;
        match opcode {
            Opcode::Trunc => {
                if set(TIO_NO_UNSIGNED_WRAP) {
                    self.out.push(" nuw");
                }
                if set(TIO_NO_SIGNED_WRAP) {
                    self.out.push(" nsw");
                }
            }
            Opcode::ZExt if set(PNNI_NON_NEG) => self.out.push(" nneg"),
            Opcode::UiToFp => {
                // (Its fast-math flags are after its own.)
                self.fast_math(flags >> 1);
                if set(PNNI_NON_NEG) {
                    self.out.push(" nneg");
                }
            }
            Opcode::AddrSpaceCast if set(ASCI_NON_NULL) => self.out.push(" nonnull"),
            Opcode::SiToFp | Opcode::FpTrunc | Opcode::FpExt => self.fast_math(flags),
            _ => {}
        }
    }

    /// A `getelementptr`'s flags.
    pub(super) fn pointer_flags(&mut self, flags: u64) {
        let set = |bit: u32| flags >> bit & 1 != 0;
        if set(GEP_INBOUNDS) {
            self.out.push(" inbounds");
        } else if set(GEP_NUSW) {
            self.out.push(" nusw");
        }
        if set(GEP_NUW) {
            self.out.push(" nuw");
        }
    }

    /// A comparison's predicate.
    pub(super) fn predicate(&mut self, p: u64) {
        const FLOAT: [&str; 16] = [
            "false", "oeq", "ogt", "oge", "olt", "ole", "one", "ord", "uno", "ueq", "ugt", "uge",
            "ult", "ule", "une", "true",
        ];
        const INTEGER: [&str; 10] = [
            "eq", "ne", "ugt", "uge", "ult", "ule", "sgt", "sge", "slt", "sle",
        ];
        let name = usize::try_from(p)
            .ok()
            .and_then(|p| FLOAT.get(p).or_else(|| INTEGER.get(p.checked_sub(32)?)));
        self.out.push(name.unwrap_or(&"unknown"));
    }

    /// ` syncscope("x") ordering`.
    fn atomic(&mut self, ordering: u64, scope: u64) {
        self.sync_scope(scope);
        self.ordering(ordering);
    }

    fn sync_scope(&mut self, scope: u64) {
        let scopes = &self.module().sync_scope_names;
        // Without names, the two LLVM always has: one thread, and all.
        let name = match usize::try_from(scope).ok().and_then(|s| scopes.get(s)) {
            Some(n) => n.as_slice(),
            None if scope == 0 => b"singlethread",
            None => b"",
        };
        if !name.is_empty() {
            self.out.push(" syncscope(");
            self.out.quoted(name);
            self.out.push(")");
        }
    }

    fn ordering(&mut self, ordering: u64) {
        self.out.push(match u32::try_from(ordering) {
            Ok(ORDERING_NOTATOMIC) => " not_atomic",
            Ok(ORDERING_UNORDERED) => " unordered",
            Ok(ORDERING_MONOTONIC) => " monotonic",
            Ok(ORDERING_ACQUIRE) => " acquire",
            Ok(ORDERING_RELEASE) => " release",
            Ok(ORDERING_ACQREL) => " acq_rel",
            _ => " seq_cst",
        });
    }

    fn aligned(&mut self, exponent: u64) {
        if let Some(a) = alignment(exponent) {
            self.out.format(format_args!(", align {a}"));
        }
    }

    fn load_or_store(&mut self, f: Fields<'_>) {
        let (i, module) = (f.instruction, self.module());
        let load = i.opcode == Opcode::Load;
        let mut slot = 0;
        skip_value(module, f.ops, &mut slot, f.next);
        match i.code {
            // The type loaded is written, but in old records.
            FUNC_CODE_INST_LOAD => slot += usize::from(f.ops.len() == slot + 3),
            FUNC_CODE_INST_LOADATOMIC => slot += usize::from(f.ops.len() >= slot + 5),
            FUNC_CODE_INST_STORE_OLD | FUNC_CODE_INST_STOREATOMIC_OLD => slot += 1,
            _ => skip_value(module, f.ops, &mut slot, f.next),
        }
        // Then: alignment, volatile, ordering, scope, elementwise.
        let field = |i: usize| f.ops.get(slot + i).copied().unwrap_or(0);
        let atomic = matches!(
            i.code,
            FUNC_CODE_INST_LOADATOMIC | FUNC_CODE_INST_STOREATOMIC | FUNC_CODE_INST_STOREATOMIC_OLD
        );
        self.out.push(i.opcode.name());
        for (set, word) in [
            (atomic, " atomic"),
            (field(1) != 0, " volatile"),
            (atomic && field(4) != 0, " elementwise"),
        ] {
            if set {
                self.out.push(word);
            }
        }
        self.out.push(" ");
        if load {
            self.result_type(i);
            self.out.push(", ");
            self.list(f.operands, ", ", |w, o| w.typed_operand(*o));
        } else {
            // The value is written before where it's stored.
            self.list(f.operands.iter().rev(), ", ", |w, o| w.typed_operand(*o));
        }
        if atomic {
            self.atomic(field(2), field(3));
        }
        self.aligned(field(0));
    }

    /// `cmpxchg` and `atomicrmw`.
    fn exchange(&mut self, f: Fields<'_>) {
        let (i, module) = (f.instruction, self.module());
        let mut slot = 0;
        skip_value(module, f.ops, &mut slot, f.next);
        match i.code {
            FUNC_CODE_INST_CMPXCHG => {
                skip_value(module, f.ops, &mut slot, f.next);
                slot += 1;
            }
            FUNC_CODE_INST_CMPXCHG_OLD => slot += 2,
            FUNC_CODE_INST_ATOMICRMW_OLD => slot += 1,
            _ => skip_value(module, f.ops, &mut slot, f.next),
        }
        let field = |i: usize| f.ops.get(slot + i).copied().unwrap_or(0);
        if i.opcode == Opcode::AtomicCmpXchg {
            // Volatile, success, scope, failure, weak, alignment.
            self.out.push("cmpxchg");
            if field(4) != 0 {
                self.out.push(" weak");
            }
            if field(0) != 0 {
                self.out.push(" volatile");
            }
            self.out.push(" ");
            self.list(f.operands, ", ", |w, o| w.typed_operand(*o));
            self.sync_scope(field(2));
            self.ordering(field(1));
            self.ordering(field(3));
            self.exchange_alignment(field(5), f.operands.get(1).copied());
            return;
        }
        // Operation, volatile, ordering, scope, alignment.
        const OPERATIONS: [&str; 23] = [
            "xchg",
            "add",
            "sub",
            "and",
            "nand",
            "or",
            "xor",
            "max",
            "min",
            "umax",
            "umin",
            "fadd",
            "fsub",
            "fmax",
            "fmin",
            "uinc_wrap",
            "udec_wrap",
            "usub_cond",
            "usub_sat",
            "fmaximum",
            "fminimum",
            "fmaximumnum",
            "fminimumnum",
        ];
        let operation = field(0);
        let elementwise = u64::from(RMW_ELEMENTWISE_FLAG);
        self.out.push("atomicrmw");
        if field(1) != 0 {
            self.out.push(" volatile");
        }
        if operation & elementwise != 0 {
            self.out.push(" elementwise");
        }
        let name = usize::try_from(operation & !elementwise)
            .ok()
            .and_then(|o| OPERATIONS.get(o));
        self.out.push(" ");
        self.out.push(name.unwrap_or(&"<unknown operation>"));
        self.out.push(" ");
        self.list(f.operands, ", ", |w, o| w.typed_operand(*o));
        self.atomic(field(2), field(3));
        self.exchange_alignment(field(4), f.operands.get(1).copied());
    }

    /// An atomic exchange's alignment: always written; an old record has
    /// none, and the value's size is it.
    fn exchange_alignment(&mut self, exponent: u64, value: Option<Operand>) {
        if exponent != 0 {
            self.aligned(exponent);
            return;
        }
        let ty = value
            .and_then(|o| self.operand_type(o))
            .and_then(|t| self.find_type(t));
        let bits = match ty {
            Some(Type::Integer(w) | Type::Byte(w)) => u64::from(*w),
            Some(Type::Float) => 32,
            Some(Type::Half | Type::BFloat) => 16,
            Some(Type::Double | Type::Pointer { .. }) => 64,
            _ => return,
        };
        self.out.format(format_args!(
            ", align {}",
            bits.div_ceil(8).next_power_of_two()
        ));
    }

    /// The address space of pointer type `ty`.
    fn address_space(&self, ty: Option<u32>) -> Option<u32> {
        match self.find_type(ty?)? {
            Type::Pointer { address_space, .. } => Some(*address_space),
            _ => None,
        }
    }

    fn alloca(&mut self, ty: Option<u32>, named: Option<u32>, operands: &[Operand], ops: &[u64]) {
        let field = |i: usize| ops.get(i).copied().unwrap_or(0);
        let packed = field(3);
        self.out.push("alloca ");
        if packed >> 5 & 1 != 0 {
            self.out.push("inalloca ");
        }
        if packed >> 7 & 1 != 0 {
            self.out.push("swifterror ");
        }
        if let Some(t) = named {
            self.ty(t);
        }
        for &o in operands {
            // One of them, an i32, is what's said by nothing.
            let one = match o {
                Operand::Value(v) => self
                    .constant_of(v)
                    .is_some_and(|c| c.kind == ConstantKind::Integer(1)),
                _ => false,
            };
            let ty = self.operand_type(o).and_then(|t| self.find_type(t));
            if !one || ty != Some(&Type::Integer(32)) {
                self.out.push(", ");
                self.typed_operand(o);
            }
        }
        // The alignment's low five bits, and three more.
        self.aligned(packed & 0x1F | (packed >> 8 & 7) << 5);
        // (The pointer's: the record has it only if it isn't the layout's.)
        if let Some(space) = self.address_space(ty).filter(|&s| s != 0) {
            self.out.format(format_args!(", addrspace({space})"));
        }
    }

    fn switch(&mut self, operands: &[Operand]) {
        self.out.push("switch ");
        self.list(operands.iter().take(2), ", ", |w, o| w.typed_operand(*o));
        self.out.push(" [");
        let mut value = None;
        for &o in operands.iter().skip(2) {
            if self.out.full() {
                break;
            }
            let Operand::Block(_) = o else {
                value = Some(o);
                continue;
            };
            self.out.push("\n    ");
            match value.take() {
                Some(v) => self.typed_operand(v),
                None => self.out.push("<case range>"),
            }
            self.out.push(", ");
            self.typed_operand(o);
        }
        self.out.push("\n  ]");
    }

    fn landing_pad(&mut self, f: Fields<'_>) {
        self.out.push("landingpad ");
        self.result_type(f.instruction);
        let mut slot = 1;
        let mut operands = f.operands;
        if f.instruction.code == FUNC_CODE_INST_LANDINGPAD_OLD {
            // The personality, which is the function's now.
            skip_value(self.module(), f.ops, &mut slot, f.next);
            operands = operands.get(1..).unwrap_or(&[]);
        }
        if f.ops.get(slot).is_some_and(|&v| v != 0) {
            self.out.push("\n          cleanup");
        }
        slot += 2;
        for &o in operands {
            let filter = f.ops.get(slot).is_some_and(|&v| v != 0);
            slot += 1;
            skip_value(self.module(), f.ops, &mut slot, f.next);
            self.out.push(if filter {
                "\n          filter "
            } else {
                "\n          catch "
            });
            self.typed_operand(o);
        }
    }

    /// `catchswitch`, `catchpad`, and `cleanuppad`.
    fn pad(&mut self, f: Fields<'_>) {
        let (parent, rest) = f.operands.split_at(f.operands.len().min(1));
        self.out.push(f.instruction.opcode.name());
        self.out.push(" within ");
        self.list(parent, "", |w, o| w.operand(*o));
        self.out.push(" [");
        if f.instruction.opcode != Opcode::CatchSwitch {
            self.list(rest, ", ", |w, o| w.typed_operand(*o));
            self.out.push("]");
            return;
        }
        let handlers = usize::try_from(f.ops.get(1).copied().unwrap_or(0))
            .unwrap_or(usize::MAX)
            .min(rest.len());
        let (handlers, unwind) = rest.split_at(handlers);
        self.list(handlers, ", ", |w, o| w.typed_operand(*o));
        self.out.push("] unwind ");
        match unwind.first() {
            Some(o) => self.typed_operand(*o),
            None => self.out.push("to caller"),
        }
    }

    /// `call`, `invoke`, and `callbr`.
    fn call(&mut self, n: u32, f: Fields<'_>, details: &Details<'_>) {
        let (i, ops) = (f.instruction, f.ops);
        let field = |i: usize| ops.get(i).copied().unwrap_or(0);
        let info = field(1);
        let set = |bit: u32| info >> bit & 1 != 0;
        // Where the function type is, if it's written.
        let mut slot = match i.opcode {
            Opcode::Invoke => 4,
            Opcode::CallBr => 4 + usize::try_from(field(3)).unwrap_or(0).min(ops.len()),
            _ => 2,
        };
        if i.opcode == Opcode::Call {
            self.out.push(if set(CALL_MUSTTAIL) {
                "musttail "
            } else if set(CALL_TAIL) {
                "tail "
            } else if set(CALL_NOTAIL) {
                "notail "
            } else {
                ""
            });
        }
        self.out.push(i.opcode.name());
        if i.opcode == Opcode::Call && set(CALL_FMF) {
            self.fast_math(field(slot));
            slot += 1;
        }
        let explicit = set(if i.opcode == Opcode::Invoke {
            13
        } else {
            CALL_EXPLICIT_TYPE
        });
        let convention = if i.opcode == Opcode::Invoke {
            low32(info & 0x3FF)
        } else {
            low32((info & 0x7FF) >> CALL_CCONV)
        };
        if convention != 0 {
            self.out.push(" ");
            self.calling_convention(convention);
        }
        let attributes = self.attributes(details.attributes.get(&n).copied().unwrap_or(0));
        if let Some(g) = attributes.returned {
            self.out.push(" ");
            self.attribute_set(&g.attributes, false);
        }
        let blocks = f
            .operands
            .iter()
            .take_while(|o| matches!(o, Operand::Block(_)))
            .count();
        let (blocks, values) = f.operands.split_at(blocks);
        let Some((&callee, arguments)) = values.split_first() else {
            self.out.push(" <badref>()");
            return;
        };
        let function_type = if explicit {
            Some(low32(field(slot)))
        } else {
            // Old bitcode's, through the callee's pointer.
            match self.operand_type(callee).and_then(|t| self.find_type(t)) {
                Some(Type::Pointer { pointee, .. }) => *pointee,
                _ => None,
            }
        };
        if i.opcode != Opcode::CallBr {
            let space = match self.operand_type(callee).and_then(|t| self.find_type(t)) {
                Some(Type::Pointer { address_space, .. }) => *address_space,
                _ => 0,
            };
            if space != 0 || self.module().program_address_space() != 0 {
                self.out.format(format_args!(" addrspace({space})"));
            }
        }
        self.out.push(" ");
        match function_type.map(|t| (t, self.find_type(t))) {
            Some((_, Some(Type::Function { ret, vararg, .. }))) if !vararg => self.ty(*ret),
            Some((t, Some(Type::Function { .. }))) => self.ty(t),
            _ => self.result_type(i),
        }
        self.out.push(" ");
        self.operand(callee);
        let bundles = details.bundles.get(&n).map_or(&[][..], Vec::as_slice);
        let bundled: usize = bundles.iter().map(|b| b.1).sum();
        let (arguments, bundled) = arguments.split_at(arguments.len().saturating_sub(bundled));
        self.arguments(
            arguments,
            &attributes,
            set(CALL_MUSTTAIL) && i.opcode == Opcode::Call,
        );
        if let Some(g) = attributes.function {
            self.attribute_group(g);
        }
        self.bundles(bundles, bundled);
        match i.opcode {
            Opcode::Invoke => {
                self.out.push("\n          to ");
                self.list(blocks, " unwind ", |w, o| w.typed_operand(*o));
            }
            Opcode::CallBr => {
                self.out.push("\n          to ");
                self.list(blocks.iter().take(1), "", |w, o| w.typed_operand(*o));
                self.out.push(" [");
                self.list(blocks.iter().skip(1), ", ", |w, o| w.typed_operand(*o));
                self.out.push("]");
            }
            _ => {}
        }
    }

    fn arguments(&mut self, arguments: &[Operand], attributes: &Attributes<'_>, must_tail: bool) {
        self.out.push("(");
        self.list(arguments.iter().enumerate(), ", ", |w, (i, &o)| {
            match o {
                Operand::Value(v) => match w.value_type(v) {
                    Some(t) => w.ty(t),
                    None => w.out.push("<unknown type>"),
                },
                Operand::Block(_) => w.out.push("label"),
                Operand::Metadata(_) => w.out.push("metadata"),
            }
            if let Some(g) = attributes.parameter(i) {
                w.out.push(" ");
                w.attribute_set(&g.attributes, false);
            }
            w.out.push(" ");
            w.operand(o);
        });
        // A tail call of a function with more arguments passes them on.
        let vararg = self
            .body
            .and_then(|b| self.module().body_function(b))
            .and_then(|f| self.module().types.function(f.function_type))
            .is_some_and(|(_, _, vararg)| vararg);
        if must_tail && vararg {
            self.out
                .push(if arguments.is_empty() { "..." } else { ", ..." });
        }
        self.out.push(")");
    }

    /// ` [ "deopt"(i32 1) ]`: a call's operand bundles.
    fn bundles(&mut self, bundles: &[(u32, usize)], mut operands: &[Operand]) {
        if bundles.is_empty() {
            return;
        }
        self.out.push(" [ ");
        self.list(bundles, ", ", |w, &(tag, n)| {
            let (these, rest) = operands.split_at(n.min(operands.len()));
            operands = rest;
            let name = w.module().operand_bundle_tags.get(tag as usize);
            w.out.quoted(name.map_or(b"<unknown>", Vec::as_slice));
            w.out.push("(");
            w.list(these, ", ", |w, o| w.typed_operand(*o));
            w.out.push(")");
        });
        self.out.push(" ]");
    }
}
