//! What runs when an image is loaded, before its `main` (see
//! [`turbonop_references::startup`]), with what each function calls.

use std::cell::OnceCell;
use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;

use serde::Serialize;
use turbonop_debuginfo::SourceLines;
use turbonop_image::{AnyImage, ImageView};
use turbonop_program::Program;
use turbonop_references::startup;
use turbonop_references::xref::Xref;
use turbonop_xref::Edge;

use crate::{Address, Error, Session, managed};

/// Which image, and how much of what its functions call.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The image.
    pub image: &'a Path,
    /// Its debug information, if it isn't to be found.
    pub debug: Option<&'a Path>,
    /// What to give of the functions called.
    pub calls: Calls,
}

/// What to give of the functions a function calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Calls {
    /// How many there are.
    Counted,
    /// Those each function that runs calls itself.
    Direct,
    /// Those, what they call, and so on, to so many levels: each function
    /// expanded where it is first, and [`Function::above`] later.
    Tree(usize),
}

/// What runs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Response {
    /// Whether the image is a library, which has no main of its own.
    pub is_library: bool,
    /// What runs, in order.
    pub phases: Vec<Phase>,
    /// The program's own code, which runs next.
    pub main: Option<Function>,
    /// What may run besides, that nothing in the image tells.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub not_known: Vec<&'static str>,
    /// That no debug information was found, and what the answer rests on
    /// instead, if so.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// Functions that run for one reason, one after another.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Phase {
    /// Its name.
    pub name: String,
    /// What it is.
    pub detail: &'static str,
    /// Its functions, in order.
    pub entries: Vec<Function>,
}

/// A function.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Function {
    /// Its node in the graph of references: what [`callees`] takes. None if
    /// no function is known at its address.
    pub node: Option<u32>,
    /// Its name, or its address.
    pub name: String,
    /// Its address, at the image's preferred base.
    pub address: Address,
    /// The source file it is in.
    pub source: Option<String>,
    /// The line it starts at.
    pub line: Option<u32>,
    /// How many functions it calls.
    pub callee_count: usize,
    /// Whether its caller jumps to it, rather than calls it.
    pub jump: bool,
    /// The slot that holds its address, if one does.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slot: Option<Address>,
    /// The functions it calls, if they were asked for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub calls: Option<Vec<Function>>,
    /// Whether it is before this in a tree, with what it calls.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub above: bool,
}

/// What a function calls.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Callees {
    /// The function's node.
    pub node: u32,
    /// Those it calls.
    pub callees: Vec<Function>,
}

/// What runs when an image is loaded.
///
/// # Errors
///
/// An image that can't be read.
pub fn compute(session: &Session, request: &Request<'_>) -> Result<Response, Error> {
    let opened = session.open_or_infer(request.image, request.debug)?;
    let program = opened.program()?;
    let model = program.model()?;
    let x = program.references()?;
    session.check()?;
    let found = startup::startup(&program.image, x, model);
    let mut functions = Functions::new(&program, x);
    functions.many = found.phases.iter().map(|p| p.entries.len()).sum::<usize>() > MANY;
    let phases = found
        .phases
        .iter()
        .map(|p| Phase {
            name: p.name.clone(),
            detail: p.detail,
            entries: p
                .entries
                .iter()
                .map(|e| {
                    let mut f = match e.node {
                        Some(n) => functions.listed(n, request.calls),
                        None => functions.unknown(e.addr),
                    };
                    f.slot = e.slot.map(|a| functions.shown(a));
                    f
                })
                .collect(),
        })
        .collect();
    // (What main calls is the program's own, not what runs before it.)
    let of_main = match request.calls {
        Calls::Tree(_) => Calls::Counted,
        calls => calls,
    };
    Ok(Response {
        is_library: found.library,
        phases,
        main: found.main.map(|m| functions.listed(m, of_main)),
        not_known: found.unknown,
        notes: managed::with(
            crate::session::notes(&opened),
            &program,
            managed::INITIALIZERS,
        ),
    })
}

/// What the function of an image whose node is `node` calls.
///
/// # Errors
///
/// As [`compute`]'s; [`Error::NotFound`], if it has no such node.
pub fn callees(session: &Session, request: &Request<'_>, node: u32) -> Result<Callees, Error> {
    let opened = session.open_or_infer(request.image, request.debug)?;
    let program = opened.program()?;
    let x = program.references()?;
    if node as usize >= x.names.len() {
        return Err(Error::NotFound(format!("no node {node}")));
    }
    Ok(Callees {
        node,
        callees: Functions::new(&program, x).called_by(node),
    })
}

/// From how many initializers on every line of the program is read, on every
/// core, and not those of each function's object as it comes.
const MANY: usize = 64;

/// The functions of a program, as they are given.
struct Functions<'x, 'data> {
    program: &'x Program<'data>,
    image: &'x AnyImage<'data>,
    x: &'x Xref,
    locator: turbonop_debuginfo::Locator<'x, 'data>,
    /// Those given in a tree.
    seen: HashSet<u32>,
    /// Whether there are [`MANY`].
    many: bool,
    lines: OnceCell<Option<Arc<SourceLines>>>,
}

impl<'x, 'data> Functions<'x, 'data> {
    fn new(program: &'x Program<'data>, x: &'x Xref) -> Self {
        Self {
            program,
            image: &program.image,
            x,
            locator: program.debug.locator(),
            seen: HashSet::new(),
            many: false,
            lines: OnceCell::new(),
        }
    }

    /// An address as the image's tools show it.
    fn shown(&self, address: u64) -> Address {
        Address(self.image.shown_address(address))
    }

    /// What is at `address`, where no function is known.
    fn unknown(&self, address: u64) -> Function {
        Function {
            node: None,
            name: self.shown(address).to_string(),
            address: self.shown(address),
            source: None,
            line: None,
            callee_count: 0,
            jump: false,
            slot: None,
            calls: None,
            above: false,
        }
    }

    /// Where the function `name` starts in the source, of those folded
    /// together at `start`: its file and line, if they are known to be its.
    fn line_among(&self, start: u64, name: &str) -> Option<(String, u32)> {
        let symbols = self.program.symbols().ok()?;
        // (Read once: it is of every line of the program.)
        let lines = self
            .lines
            .get_or_init(|| self.program.source_lines().ok())
            .as_deref()?;
        let from = symbols.partition_point(|s| s.addr < start);
        let mut here = symbols[from..].iter().take_while(|s| s.addr == start);
        let symbol = here.find(|s| s.name == name)?;
        let span = turbonop_program_model::source_lines::first_span(lines, symbol)?;
        Some((lines.files.get(span.file as usize)?.clone(), span.line))
    }

    /// The function `n`, alone.
    fn one(&mut self, n: u32, edge: Option<Edge>) -> Function {
        let node = self.x.graph.nodes().get(n as usize);
        let (start, end) = node.map_or((0, 0), |n| (n.start, n.end));
        let name = self.x.names.get(n as usize);
        let place = match (self.x.aliases.get(n as usize), name) {
            // (At its address are the lines of each folded with it.)
            (Some(others), Some(name)) if !others.is_empty() => self.line_among(start, name),
            (_, Some(name)) if self.many => self
                .line_among(start, name)
                .or_else(|| self.locator.function_line(start, end)),
            _ => self.locator.function_line(start, end),
        };
        Function {
            node: Some(n),
            name: name.cloned().unwrap_or_else(|| "?".to_string()),
            line: place.as_ref().map(|p| p.1).filter(|&l| l > 0),
            source: place.map(|p| p.0),
            callee_count: startup::callees(self.image, self.x, n).len(),
            jump: edge == Some(Edge::Jump),
            ..self.unknown(start)
        }
    }

    /// The functions `n` calls, each alone.
    fn called_by(&mut self, n: u32) -> Vec<Function> {
        startup::callees(self.image, self.x, n)
            .into_iter()
            .map(|(c, e)| self.one(c, Some(e)))
            .collect()
    }

    /// The function `n`, with `calls` of what it calls.
    fn listed(&mut self, n: u32, calls: Calls) -> Function {
        match calls {
            Calls::Counted => self.one(n, None),
            Calls::Direct => Function {
                calls: Some(self.called_by(n)),
                ..self.one(n, None)
            },
            Calls::Tree(depth) => self.tree(n, None, depth),
        }
    }

    fn tree(&mut self, n: u32, edge: Option<Edge>, depth: usize) -> Function {
        let mut f = self.one(n, edge);
        f.above = !self.seen.insert(n);
        if !f.above && depth > 0 {
            let calls = startup::callees(self.image, self.x, n)
                .into_iter()
                .map(|(c, e)| self.tree(c, Some(e), depth - 1))
                .collect();
            f.calls = Some(calls);
        }
        f
    }
}
