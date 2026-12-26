//! A function's listing as another program reads it.

use std::borrow::Cow;
use std::fmt::LowerHex;

use serde::{Serialize, Serializer};
use turbonop_debuginfo::layout::FlatField;
use turbonop_listing::disasm::{Edge, Flow};
use turbonop_program::variables::{Location, Variable, Where};

use super::Code;
use crate::Address;

impl Serialize for Code {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let l = &self.listing;
        let label = |n: usize| l.label_name(n);
        let place = |line: usize| {
            let sources = self.sources.as_ref()?;
            sources.lines.get(line).copied().flatten()
        };
        CodeForm {
            address: Address(self.address),
            size: self.size,
            sources: self.sources.as_ref().map_or(&[], |s| &s.files),
            embedded_sources: self.sources.as_ref().map_or(&[], |s| &s.embedded),
            lines: l
                .lines
                .iter()
                .enumerate()
                .map(|(i, line)| LineForm {
                    address: Address(line.address),
                    bytes: hexadecimal(&line.bytes),
                    text: &line.text,
                    flow: match line.flow {
                        Flow::Next => "next",
                        Flow::Call => "call",
                        Flow::Jump => "jump",
                        Flow::Branch => "branch",
                        Flow::Return => "return",
                        Flow::Stop => "stop",
                    },
                    label: line.label.map(label),
                    target: line.target.map(Address),
                    source_index: place(i).map(|p| p.0),
                    line: place(i).map(|p| p.1),
                    callee: self.callees.get(i).and_then(Option::as_deref),
                    il: self.il.get(i).map_or(&[], Vec::as_slice),
                })
                .collect(),
            blocks: l
                .blocks
                .iter()
                .map(|b| BlockForm {
                    label: l.lines.get(b.first).and_then(|l| l.label).map(label),
                    first_instruction: b.first,
                    instruction_count: b.count,
                    successors: b
                        .successors
                        .iter()
                        .map(|&(block, edge)| SuccessorForm {
                            block,
                            edge: match edge {
                                Edge::Next => "next",
                                Edge::Taken => "taken",
                                Edge::NotTaken => "not-taken",
                                Edge::Jump => "jump",
                            },
                        })
                        .collect(),
                })
                .collect(),
            rest: l.rest.as_ref().map(|(at, bytes)| RestForm {
                address: Address(*at),
                bytes: hexadecimal(bytes),
            }),
            heading: &self.heading,
            variables: self
                .variables
                .as_ref()
                .map(|all| all.iter().map(variable).collect()),
        }
        .serialize(serializer)
    }
}

fn hexadecimal<T: LowerHex>(bytes: &[T]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CodeForm<'a> {
    address: Address,
    size: usize,
    /// The source files, each once.
    sources: &'a [String],
    /// Those of them whose text the debug information has.
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    embedded_sources: &'a [String],
    lines: Vec<LineForm<'a>>,
    blocks: Vec<BlockForm>,
    rest: Option<RestForm>,
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    heading: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    variables: Option<Vec<VariableForm<'a>>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LineForm<'a> {
    address: Address,
    bytes: String,
    text: &'a str,
    flow: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<Address>,
    /// The method it calls, by its whole name, if its text has it otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    callee: Option<&'a str>,
    /// Its source file (its index in `sources`), and its line there.
    #[serde(skip_serializing_if = "Option::is_none")]
    source_index: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    line: Option<u32>,
    /// The IL that the code from here on is of.
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    il: &'a [String],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BlockForm {
    label: Option<String>,
    first_instruction: usize,
    instruction_count: usize,
    successors: Vec<SuccessorForm>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SuccessorForm {
    block: usize,
    edge: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RestForm {
    address: Address,
    bytes: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct VariableForm<'a> {
    name: &'a str,
    #[serde(rename = "type")]
    type_name: &'a str,
    size: u64,
    param: bool,
    inlined: bool,
    fields: Vec<FieldForm<'a>>,
    pointee: Vec<FieldForm<'a>>,
    ranges: Vec<RangeForm<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FieldForm<'a> {
    name: &'a str,
    offset: u64,
    size: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RangeForm<'a> {
    start: Address,
    end: Address,
    gaps: Vec<(Address, u64)>,
    #[serde(flatten)]
    place: PlaceForm<'a>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum PlaceForm<'a> {
    Field { register: &'a str, field: u32 },
    Register { register: Cow<'a, str> },
    Memory { base: &'a str, offset: i32 },
    Pointed { pointer: PointerForm<'a> },
}

/// Where the pointer to a variable is.
#[derive(Serialize)]
struct PointerForm<'a> {
    base: &'a str,
    offset: i32,
}

fn variable(v: &Variable) -> VariableForm<'_> {
    VariableForm {
        name: &v.name,
        type_name: &v.type_name,
        size: v.size,
        param: v.param,
        inlined: v.inlined,
        fields: v.fields.iter().map(field).collect(),
        pointee: v.pointee.iter().map(field).collect(),
        ranges: v.locations.iter().filter_map(range).collect(),
    }
}

fn field(f: &FlatField) -> FieldForm<'_> {
    FieldForm {
        name: &f.name,
        offset: f.offset,
        size: f.size,
    }
}

/// Where a variable lives over a range; `None` for a place this version has
/// no form for.
fn range(l: &Location) -> Option<RangeForm<'_>> {
    Some(RangeForm {
        start: Address(l.start),
        end: Address(l.end),
        gaps: l.gaps.iter().map(|&(at, n)| (Address(at), n)).collect(),
        place: match &l.place {
            Where::Register(register) => PlaceForm::Register {
                register: register.into(),
            },
            // (As WebAssembly's are named.)
            Where::Slot { slot, param } => PlaceForm::Register {
                register: format!("{} {slot}", if *param { "argument" } else { "local" }).into(),
            },
            Where::Memory { base, offset } => PlaceForm::Memory {
                base,
                offset: *offset,
            },
            Where::Pointed { base, offset } => PlaceForm::Pointed {
                pointer: PointerForm {
                    base,
                    offset: *offset,
                },
            },
            Where::Field { register, field } => PlaceForm::Field {
                register,
                field: *field,
            },
            _ => return None,
        },
    })
}
