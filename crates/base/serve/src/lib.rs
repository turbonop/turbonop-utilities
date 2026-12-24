//! The plumbing of a program that is kept running and asked things on its
//! standard input, one JSON message a line, and answers on its standard
//! output: what `serve` (an editor's requests) and `mcp` (the Model Context
//! Protocol) of each of our programs share. What the requests ask, and what
//! their answers say, is each program's own.
//!
//! - [`Lines`] reads the input a line at a time, holding no more of one than
//!   it may: what a line holds never ends the reading.
//! - [`Output`] writes whole messages, from any thread.
//! - [`serve`] runs a [`Service`]'s requests, so many at once, each on its
//!   own thread; the rest wait their turn. It never stops reading while
//!   they run, so that a request can be cancelled ([`Cancellation`]) however
//!   many are before it. Each request is answered once: one that panics, or
//!   that there is no room for, with an error.
//! - [`editor`] is the form of the messages an editor's extension sends.
//! - [`mcp`] is the Model Context Protocol, for any set of tools.

mod lines;
mod output;
mod requests;

pub mod editor;
pub mod mcp;

pub use lines::{Line, Lines};
pub use output::Output;
pub use requests::{Asked, Cancellation, Failure, Limits, Service, serve};
