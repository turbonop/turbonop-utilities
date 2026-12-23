//! A WebAssembly function's listing. Its control flow is structured: a
//! branch names the enclosing block it leaves (or the loop it goes back
//! to) by how many it is in, not an address. Here each is followed to the
//! instruction it means, so that a function has the basic blocks that one
//! of any other instruction set has.

use turbonop_isa_code::Flow;
use turbonop_wasm_isa::code::{self, Imm};

use crate::disasm::{Block, Edge, Labels, Line, Listing};

/// How deep a listing indents nested blocks; deeper ones say their depth.
/// (Blocks nested without end would make the listing grow as the square of
/// the code.)
const MAX_INDENT: usize = 32;

/// The function `name`'s listing, from its `body` (its locals, then its
/// instructions), which is at `address` (its offset into the code
/// section, as DWARF has it).
/// `functions` has a function's name and address, by its index. Its instructions are
/// indented by the blocks they are in; with [`Labels::Blocks`], a branch
/// says the label it goes to.
///
/// # Errors
///
/// Locals that can't be read.
pub fn decode(
    name: String,
    body: &[u8],
    address: u64,
    functions: &dyn Fn(u32) -> Option<(String, Option<u64>)>,
    style: Labels,
) -> Result<Listing, turbonop_core::Error> {
    let locals = code::locals(body)?;
    let start = locals.code_start.min(body.len());
    let mut lines = Vec::new();
    if !locals.groups.is_empty() {
        lines.push(Line {
            address,
            bytes: body[..start].to_vec(),
            text: locals_text(&locals),
            label: None,
            flow: Flow::Next,
            target: None,
        });
    }
    let mut control = Control::default();
    // (The line of locals is no instruction of the control flow's.)
    for _ in &lines {
        control.steps.push(Step::default());
    }
    let mut rest = None;
    let mut depth = 0usize;
    for (offset, decoded) in code::instructions(&body[start..]) {
        let at = start + offset;
        let pc = address.saturating_add(at as u64);
        let Ok(i) = decoded else {
            rest = Some((pc, body[at..].to_vec()));
            break;
        };
        let bytes = &body[at..(at + i.len()).min(body.len())];
        let opcode = i.opcode();
        let (change, continues) = (code::nesting(opcode), code::is_continuation(opcode));
        if change < 0 || continues {
            depth = depth.saturating_sub(1);
        }
        let mut text = if depth <= MAX_INDENT {
            "  ".repeat(depth)
        } else {
            format!("{}[depth {depth}] ", "  ".repeat(MAX_INDENT))
        };
        text.push_str(&i.text(&body[at..]).to_string());
        let mut callee = None;
        // Calls (`call`, `return_call`) and `ref.func`: the callee's name.
        if let (Imm::Index(f), (0, 0x10 | 0x12 | 0xD2)) =
            (i.immediates(), (opcode.prefix(), opcode.code()))
            && let Some((name, address)) = functions(f)
        {
            text.push_str(&format!(" <{name}>"));
            callee = address.filter(|_| opcode.code() != 0xD2);
        }
        if change > 0 || continues {
            depth += 1;
        }
        control.add(opcode, i.immediates_in(&body[at..]));
        lines.push(Line {
            address: pc,
            bytes: bytes.to_vec(),
            text,
            label: None,
            flow: control.steps.last().map_or(Flow::Next, |s| s.flow),
            target: callee,
        });
    }
    let blocks = control.blocks();
    // A branch's own target, if it has just one. (`if` and `else` go where
    // the nesting shows.)
    let addresses: Vec<u64> = lines.iter().map(|l| l.address).collect();
    for (line, step) in lines.iter_mut().zip(&control.steps) {
        if let ([target], true) = (&step.branches[..], step.explicit) {
            let target = usize::try_from(*target).ok();
            line.target = target.and_then(|t| addresses.get(t).copied());
        }
    }
    let mut listing = Listing {
        name,
        lines,
        blocks,
        rest,
        labels: style,
    };
    if style == Labels::Blocks {
        label(&mut listing, &control);
    }
    Ok(listing)
}

/// Labels each block a branch lands on, or that follows one (all but the
/// first, unless a branch lands there), and has each branch name its own.
fn label(l: &mut Listing, control: &Control) {
    let landed = control.steps.iter().any(|s| s.branches.contains(&0));
    let mut next = 1;
    for b in &l.blocks {
        if (b.first != 0 || landed)
            && let Some(line) = l.lines.get_mut(b.first)
        {
            line.label = Some(next);
            next += 1;
        }
    }
    let labels: Vec<Option<usize>> = l.lines.iter().map(|l| l.label).collect();
    for (line, step) in l.lines.iter_mut().zip(&control.steps) {
        if !step.explicit {
            continue;
        }
        let mut names = Vec::new();
        for &t in &step.branches {
            let label = usize::try_from(t).ok().and_then(|t| *labels.get(t)?);
            if let Some(n) = label {
                names.push(format!("L{n}"));
            }
        }
        if !names.is_empty() {
            line.text.push_str(&format!(" <{}>", names.join(" ")));
        }
    }
}

/// `(local i32 i32 f64)`.
fn locals_text(locals: &code::Locals) -> String {
    let mut out = String::from("(local");
    for (n, t) in &locals.groups {
        // (A group can claim billions of locals: their count, then.)
        if *n <= 8 {
            for _ in 0..*n {
                out.push_str(&format!(" {t}"));
            }
        } else {
            out.push_str(&format!(" {t}*{n}"));
        }
    }
    out.push(')');
    out
}

/// What an instruction does to the flow of control.
#[derive(Debug)]
struct Step {
    flow: Flow,
    /// Where it may branch, by its instructions' indexes, each once.
    branches: Vec<u64>,
    /// Whether it names what it branches to (`br`, not `else`).
    explicit: bool,
}

impl Default for Step {
    fn default() -> Self {
        Step {
            flow: Flow::Next,
            branches: Vec::new(),
            explicit: false,
        }
    }
}

/// A block the instructions being read are in.
#[derive(Debug, Default)]
struct Frame {
    /// A loop's first instruction, which its label is.
    top: Option<u64>,
    /// An `if` with no `else` yet.
    condition: Option<usize>,
    /// The instructions that go to its end.
    to_end: Vec<usize>,
}

/// The flow of control of the instructions read so far.
#[derive(Debug, Default)]
struct Control {
    steps: Vec<Step>,
    /// The blocks open, the function's own not among them.
    open: Vec<Frame>,
    /// The instructions that leave the function's own block.
    leave: Vec<usize>,
}

impl Control {
    fn add(&mut self, opcode: turbonop_wasm_isa::Opcode, immediates: Imm<'_>) {
        let at = self.steps.len();
        self.steps.push(Step::default());
        let flow = match (opcode.prefix(), opcode.code()) {
            // `unreachable`, `throw`, `rethrow`, `throw_ref`. (Where an
            // exception is caught isn't followed, as for a processor's.)
            (0, 0x00 | 0x08 | 0x09 | 0x0A) => Flow::Stop,
            // `block`, `try`, `try_table`.
            (0, 0x02 | 0x06 | 0x1F) => {
                self.open.push(Frame::default());
                Flow::Next
            }
            // `loop`
            (0, 0x03) => {
                self.open.push(Frame {
                    top: Some(at as u64),
                    ..Frame::default()
                });
                Flow::Next
            }
            // `if`
            (0, 0x04) => {
                self.open.push(Frame {
                    condition: Some(at),
                    ..Frame::default()
                });
                Flow::Branch
            }
            // `else`, `catch`, `catch_all`: what comes before goes to the
            // end; an `if` that doesn't hold goes past `else`.
            (0, 0x05 | 0x07 | 0x19) => {
                if let Some(frame) = self.open.last_mut() {
                    frame.to_end.push(at);
                    if let Some(condition) = frame.condition.take() {
                        self.steps[condition].branches.push(at as u64 + 1);
                    }
                }
                Flow::Jump
            }
            // `end`, `delegate`
            (0, 0x0B | 0x18) => match self.open.pop() {
                Some(frame) => {
                    for from in frame.to_end.into_iter().chain(frame.condition) {
                        self.steps[from].branches.push(at as u64);
                    }
                    Flow::Next
                }
                // (The function's own.)
                None => {
                    for from in std::mem::take(&mut self.leave) {
                        self.steps[from].branches.push(at as u64);
                    }
                    Flow::Return
                }
            },
            // `br`, `br_table`
            (0, 0x0C | 0x0E) => Flow::Jump,
            // `br_if`, `br_on_null`, `br_on_non_null`, `br_on_cast`,
            // `br_on_cast_fail`
            (0, 0x0D | 0xD5 | 0xD6) | (0xFB, 24 | 25) => Flow::Branch,
            // `return`, and the calls that are one.
            (0, 0x0F | 0x12 | 0x13 | 0x15) => Flow::Return,
            (0, 0x10 | 0x11 | 0x14) => Flow::Call,
            _ => Flow::Next,
        };
        self.steps[at].flow = flow;
        if !matches!(flow, Flow::Jump | Flow::Branch) {
            return;
        }
        match immediates {
            Imm::Index(n) | Imm::BrOnCast { label: n, .. } => self.branch(at, n),
            Imm::BrTable(labels) => {
                let mut labels: Vec<u32> = labels.collect();
                labels.sort_unstable();
                labels.dedup();
                for n in labels {
                    self.branch(at, n);
                }
            }
            _ => {}
        }
    }

    /// The instruction `at` branches to the label `n`: the block that many
    /// out from the innermost.
    fn branch(&mut self, at: usize, n: u32) {
        self.steps[at].explicit = true;
        let n = usize::try_from(n).unwrap_or(usize::MAX);
        // (More than are open names none: a damaged module's.)
        if n == self.open.len() {
            self.leave.push(at);
        } else if let Some(frame) = self
            .open
            .len()
            .checked_sub(1)
            .and_then(|last| last.checked_sub(n))
            .and_then(|i| self.open.get_mut(i))
        {
            match frame.top {
                Some(top) => self.steps[at].branches.push(top),
                None => frame.to_end.push(at),
            }
        }
    }

    /// The basic blocks, and the edges between them.
    fn blocks(&mut self) -> Vec<Block> {
        let count = self.steps.len();
        let mut starts = vec![false; count];
        if let Some(first) = starts.first_mut() {
            *first = true;
        }
        for i in 0..count {
            let step = &mut self.steps[i];
            step.branches.retain(|&t| t < count as u64);
            step.branches.sort_unstable();
            step.branches.dedup();
            for &t in &step.branches {
                starts[usize::try_from(t).unwrap_or(0)] = true;
            }
            if step.flow.ends_block() && i + 1 < count {
                starts[i + 1] = true;
            }
        }
        let firsts: Vec<usize> = (0..count).filter(|&i| starts[i]).collect();
        let block_of = |i: u64| {
            let i = usize::try_from(i).unwrap_or(usize::MAX);
            firsts.partition_point(|&f| f <= i).saturating_sub(1)
        };
        let mut out = Vec::with_capacity(firsts.len());
        for (k, &first) in firsts.iter().enumerate() {
            let end = firsts.get(k + 1).copied().unwrap_or(count);
            let last = &self.steps[end - 1];
            let on = (end < count).then_some(k + 1);
            let to = |edge| last.branches.iter().map(move |&t| (block_of(t), edge));
            let successors = match last.flow {
                Flow::Next | Flow::Call => on.map(|b| (b, Edge::Next)).into_iter().collect(),
                Flow::Jump => to(Edge::Jump).collect(),
                Flow::Branch if last.explicit => to(Edge::Taken)
                    .chain(on.map(|b| (b, Edge::NotTaken)))
                    .collect(),
                // (An `if` that holds goes on.)
                Flow::Branch => on
                    .map(|b| (b, Edge::Taken))
                    .into_iter()
                    .chain(to(Edge::NotTaken))
                    .collect(),
                Flow::Return | Flow::Stop => Vec::new(),
            };
            out.push(Block {
                first,
                count: end - first,
                successors,
            });
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listing(body: &[u8], style: Labels) -> Listing {
        let name = |i: u32| (i == 7).then(|| ("seven".to_string(), Some(0x40)));
        decode("f".into(), body, 0x100, &name, style).unwrap()
    }

    /// The blocks' (first line, successors), and their lines' texts.
    fn flow(l: &Listing) -> Vec<(usize, Vec<(usize, Edge)>)> {
        l.blocks
            .iter()
            .map(|b| (b.first, b.successors.clone()))
            .collect()
    }

    #[test]
    fn an_if_goes_to_its_else_and_both_to_its_end() {
        // local.get 0; if; call 7; else; nop; end; end
        let body = [0, 0x20, 0, 0x04, 0x40, 0x10, 7, 0x05, 0x01, 0x0B, 0x0B];
        let l = listing(&body, Labels::Blocks);
        let texts: Vec<&str> = l.lines.iter().map(|l| l.text.as_str()).collect();
        assert_eq!(
            texts,
            [
                "local.get 0",
                "if",
                "  call 7 <seven>",
                "else",
                "  nop",
                "end",
                "end"
            ]
        );
        assert_eq!(
            flow(&l),
            [
                (0, vec![(1, Edge::Taken), (2, Edge::NotTaken)]),
                (2, vec![(3, Edge::Jump)]),
                (4, vec![(3, Edge::Next)]),
                (5, vec![]),
            ]
        );
        assert_eq!(l.lines[0].address, 0x101);
        assert_eq!(l.lines[2].target, Some(0x40), "the callee's address");
        assert_eq!(l.lines[1].bytes, [0x04, 0x40]);
        // Without an else, to the end.
        let l = listing(&[0, 0x20, 0, 0x04, 0x40, 0x01, 0x0B, 0x0B], Labels::Blocks);
        assert_eq!(
            flow(&l),
            [
                (0, vec![(1, Edge::Taken), (2, Edge::NotTaken)]),
                (2, vec![(2, Edge::Next)]),
                (3, vec![]),
            ]
        );
    }

    #[test]
    fn branches_go_to_a_loops_top_a_blocks_end_and_out() {
        // block; loop; local.get 0; br_if 0; local.get 0; br_table 0 1 2 1;
        // end; end; end
        let body = [
            1, 2, 0x7F, 0x02, 0x40, 0x03, 0x40, 0x20, 0, 0x0D, 0, 0x20, 0, 0x0E, 3, 0, 1, 2, 1,
            0x0B, 0x0B, 0x0B,
        ];
        let l = listing(&body, Labels::Blocks);
        let texts: Vec<&str> = l.lines.iter().map(|l| l.text.trim_start()).collect();
        assert_eq!(texts[0], "(local i32 i32)");
        assert_eq!(texts[4], "br_if 0 <L1>");
        assert!(texts[6].ends_with(" <L1 L4 L5>"), "{}", texts[6]);
        assert_eq!(l.lines[4].target, Some(l.lines[2].address));
        assert_eq!(l.lines[6].target, None, "it has several");
        assert_eq!(
            flow(&l),
            [
                (0, vec![(1, Edge::Next)]),
                (2, vec![(1, Edge::Taken), (2, Edge::NotTaken)]),
                (5, vec![(1, Edge::Jump), (4, Edge::Jump), (5, Edge::Jump)]),
                (7, vec![(4, Edge::Next)]),
                (8, vec![(5, Edge::Next)]),
                (9, vec![]),
            ]
        );
        // Each instruction once, in order, in one block.
        assert_eq!(
            l.blocks.iter().map(|b| b.count).sum::<usize>(),
            l.lines.len()
        );
        // As text, it is as it was written: nothing is labeled.
        let plain = listing(&body, Labels::Structured);
        assert!(plain.lines.iter().all(|l| l.label.is_none()));
        assert_eq!(plain.lines[4].text.trim_start(), "br_if 0");
    }

    #[test]
    fn a_damaged_body_ends_where_it_stops_decoding() {
        // br 9, of no block; ends past the function's own; no instruction.
        let l = listing(&[0, 0x0C, 9, 0x0B, 0x0B, 0x05, 0xFF, 1], Labels::Blocks);
        assert_eq!(l.rest, Some((0x106, vec![0xFF, 1])));
        assert_eq!(l.lines[0].text, "br 9");
        assert!(l.blocks[0].successors.is_empty());
        // Nothing at all.
        let l = listing(&[0], Labels::Blocks);
        assert!(l.lines.is_empty() && l.blocks.is_empty());
        assert!(decode("f".into(), &[], 0, &|_| None, Labels::Blocks).is_err());
    }
}
