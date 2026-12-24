//! The functions, and source lines, at addresses of images (see
//! [`turbonop_program::addresses`]).

use std::path::Path;

use serde::Serialize;
use turbonop_program::addresses::{Frame, ImageAt, Symbolizer, with_symbolizer};

use crate::{Error, Session};

/// Which addresses, and of which images.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The images, and where each was loaded, if that is given.
    pub images: &'a [ImageAt],
    /// The first one's debug information, if it isn't to be found.
    pub debug: Option<&'a Path>,
    /// The addresses: hexadecimal, or `name+0x<offset>`.
    pub addresses: &'a [String],
    /// Whether they are offsets from the first image's start.
    pub offsets: bool,
    /// Whether they are return addresses: what is looked up is the call
    /// before each.
    pub returned: bool,
}

/// What is at each address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Response {
    /// Them, in the order they were asked of.
    pub addresses: Vec<Answered>,
}

/// An address, as it was given, and what is there.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Answered {
    /// It.
    pub asked: String,
    /// What is there, or why that isn't known.
    #[serde(flatten)]
    pub outcome: Outcome,
}

/// What is at an address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum Outcome {
    /// It is in an image.
    Found {
        /// The image's file name.
        image: String,
        /// The functions there: those inlined, the innermost first, then
        /// the one whose code it is. None, if nothing is known there.
        #[serde(serialize_with = "serialize_frames")]
        frames: Vec<Frame>,
    },
    /// It is in none, or isn't an address.
    Failed {
        /// Why.
        error: String,
    },
}

/// The frames, as they are serialized.
fn serialize_frames<S: serde::Serializer>(
    frames: &[Frame],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Form<'a> {
        function: &'a str,
        offset: Option<u64>,
        source: Option<&'a str>,
        line: Option<u32>,
        inlined: bool,
        inferred: bool,
    }
    serializer.collect_seq(frames.iter().map(|f| Form {
        function: &f.name,
        offset: f.offset,
        source: f.file.as_deref().filter(|f| !f.is_empty()),
        line: (f.line > 0).then_some(f.line),
        inlined: f.inlined,
        inferred: f.inferred,
    }))
}

/// Finds what is at `request`'s addresses. (What can't be told of one is
/// an answer too.)
///
/// # Errors
///
/// If an image, or the debug information given, can't be read; or
/// `session` was cancelled.
pub fn compute(session: &Session, request: &Request<'_>) -> Result<Response, Error> {
    session.check()?;
    let find = |symbolizer: &mut Symbolizer<'_>| find(symbolizer, request);
    let found = with_symbolizer(request.images, request.debug, session.slice(), find)?;
    session.check()?;
    Ok(found)
}

fn find(symbolizer: &mut Symbolizer<'_>, request: &Request<'_>) -> Response {
    let resolved: Vec<_> = (request.addresses.iter())
        .map(|a| symbolizer.resolve(a, request.offsets))
        .collect();
    // Looked up in address order (each module or unit read once, however
    // many addresses are in it), given in the order asked.
    let mut order: Vec<_> = (resolved.iter().enumerate())
        .filter_map(|(i, place)| Some((i, *place.as_ref().ok()?)))
        .collect();
    order.sort_unstable_by_key(|&(i, place)| (symbolizer.order(place), i));
    let mut found: Vec<Outcome> = resolved
        .iter()
        .map(|place| Outcome::Failed {
            error: place
                .as_ref()
                .err()
                .map(ToString::to_string)
                .unwrap_or_default(),
        })
        .collect();
    for (i, place) in order {
        found[i] = Outcome::Found {
            image: symbolizer.image_name(place).to_string(),
            frames: symbolizer.frames(place, request.returned),
        };
    }
    let asked = request.addresses.iter().cloned();
    Response {
        addresses: asked
            .zip(found)
            .map(|(asked, outcome)| Answered { asked, outcome })
            .collect(),
    }
}
