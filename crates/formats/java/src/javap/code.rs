//! Code: its instructions, handlers, frames, and local variables.

use super::*;

impl<'d> Javap<'_, 'd> {
    pub(super) fn write_code(&mut self, c: &Code<'d>, args_size: &str) {
        self.w.line("Code:");
        self.w.indent(1);
        self.w.line(&format!(
            "stack={}, locals={}, args_size={args_size}",
            c.max_stack, c.max_locals
        ));
        let mut pc = 0;
        while pc < c.code.len() {
            match bytecode::decode_at(c.code, pc) {
                // (javap names no reserved opcode.)
                Ok(i) if !matches!(i.opcode.value, 202 | 254 | 255) => {
                    self.write_instruction(&i);
                    pc += i.length as usize;
                }
                Ok(_) => {
                    self.w.line(&format!("{pc:4}: bytecode {}", c.code[pc]));
                    pc += 1;
                }
                Err(_) if bytecode::opcode(c.code[pc]).is_none() => {
                    self.w.line(&format!("{pc:4}: bytecode {}", c.code[pc]));
                    pc += 1;
                }
                Err(e) => {
                    let t = format!("Error: error at or after byte {pc}: {e}");
                    self.w.line(&t);
                    break;
                }
            }
        }
        if !c.exception_table.is_empty() {
            self.w.line("Exception table:");
            self.w.indent(1);
            self.w.line(" from    to  target type");
            for h in &c.exception_table {
                let mut s = format!(" {:5} {:5} {:5}   ", h.start_pc, h.end_pc, h.handler_pc);
                if h.catch_type == 0 {
                    s.push_str("any");
                } else {
                    let _ = write!(s, "Class {}", self.string_value(h.catch_type));
                }
                self.w.line(&s);
            }
            self.w.indent(-1);
        }
        for a in &c.attributes {
            self.write_attribute(a, None, Some(c));
        }
        self.w.indent(-1);
    }

    pub(super) fn write_instruction(&mut self, i: &bytecode::Instruction) {
        let head = format!("{:4}: {:<13} ", i.pc, i.mnemonic());
        self.w.print(&head);
        let pc = i64::from(i.pc);
        match &i.operand {
            Operand::None => {}
            Operand::Value(v) => self.w.print(&v.to_string()),
            Operand::Local(l) => self.w.print(&l.to_string()),
            Operand::Iinc { index, delta } => self.w.print(&format!("{index}, {delta}")),
            Operand::Branch(d) => self.w.print(&(pc + i64::from(*d)).to_string()),
            Operand::Constant(c) => {
                self.w.print(&format!("#{c}"));
                self.w.tab();
                let t = format!("// {}", self.constant_text(*c));
                self.w.print(&t);
            }
            Operand::InvokeInterface { index, count } => self.write_ref_and_value(*index, *count),
            Operand::InvokeDynamic { index } => self.write_ref_and_value(*index, 0),
            Operand::MultiANewArray { index, dims } => self.write_ref_and_value(*index, *dims),
            Operand::NewArray(t) => {
                let n = array_type_name(*t).map_or_else(|| format!("[type {t}]"), str::to_string);
                self.w.print(&format!(" {n}"));
            }
            Operand::TableSwitch {
                default,
                low,
                high,
                offsets,
            } => {
                self.w.print(&format!("{{ // {low} to {high}"));
                self.w.indent(3);
                for (k, o) in offsets.iter().enumerate() {
                    let key = i64::from(*low) + k as i64;
                    self.w.print(&format!("\n{key:12}: {}", pc + i64::from(*o)));
                }
                self.w
                    .print(&format!("\n     default: {}\n}}", pc + i64::from(*default)));
                self.w.indent(-3);
            }
            Operand::LookupSwitch { default, pairs } => {
                self.w.print(&format!("{{ // {}", pairs.len()));
                self.w.indent(3);
                for (k, o) in pairs {
                    self.w.print(&format!("\n{k:12}: {}", pc + i64::from(*o)));
                }
                self.w
                    .print(&format!("\n     default: {}\n}}", pc + i64::from(*default)));
                self.w.indent(-3);
            }
        }
        self.w.println();
    }

    pub(super) fn write_ref_and_value(&mut self, index: u16, value: u8) {
        self.w.print(&format!("#{index},  {value}"));
        self.w.tab();
        let t = format!("// {}", self.constant_text(index));
        self.w.print(&t);
    }

    pub(super) fn write_locals(&mut self, head: &str, v: &[LocalVariable]) {
        self.w.line(head);
        self.w.indent(1);
        self.w.line("Start  Length  Slot  Name   Signature");
        for l in v {
            let t = format!(
                "{:5} {:7} {:5} {:>5}   {}",
                l.start_pc,
                l.length,
                l.index,
                self.string_value(l.name),
                self.string_value(l.descriptor)
            );
            self.w.line(&t);
        }
        self.w.indent(-1);
    }

    pub(super) fn write_frame(&mut self, f: &StackMapFrame) {
        let head = format!("frame_type = {} /* {} */", f.frame_type, f.type_name());
        self.w.line(&head);
        self.w.indent(1);
        match &f.kind {
            FrameKind::Same => {
                if f.frame_type == 251 {
                    self.w.line(&format!("offset_delta = {}", f.offset_delta));
                }
            }
            FrameKind::SameLocals1StackItem(t) => {
                if f.frame_type == 247 {
                    self.w.line(&format!("offset_delta = {}", f.offset_delta));
                }
                self.write_map("stack", std::slice::from_ref(t));
            }
            FrameKind::Chop(_) => self.w.line(&format!("offset_delta = {}", f.offset_delta)),
            FrameKind::Append(locals) => {
                self.w.line(&format!("offset_delta = {}", f.offset_delta));
                self.write_map("locals", locals);
            }
            FrameKind::Full { locals, stack } => {
                self.w.line(&format!("offset_delta = {}", f.offset_delta));
                self.write_map("locals", locals);
                self.write_map("stack", stack);
            }
        }
        self.w.indent(-1);
    }

    pub(super) fn write_map(&mut self, name: &str, types: &[VerificationType]) {
        let mut s = format!("{name} = [");
        for (i, t) in types.iter().enumerate() {
            s.push(' ');
            match t {
                VerificationType::Top => s.push_str("top"),
                VerificationType::Integer => s.push_str("int"),
                VerificationType::Float => s.push_str("float"),
                VerificationType::Long => s.push_str("long"),
                VerificationType::Double => s.push_str("double"),
                VerificationType::Null => s.push_str("null"),
                VerificationType::UninitializedThis => s.push_str("this"),
                VerificationType::Object(c) => s.push_str(&self.constant_text(*c)),
                VerificationType::Uninitialized(o) => {
                    let _ = write!(s, "uninitialized {o}");
                }
            }
            s.push(if i + 1 == types.len() { ' ' } else { ',' });
        }
        s.push(']');
        self.w.line(&s);
    }
}
