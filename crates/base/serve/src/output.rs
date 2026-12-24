//! Output, a message at a time.

use std::io::{self, Write};
use std::sync::{Mutex, MutexGuard, PoisonError};

use serde_json::Value;

/// Where messages go: each written whole, a line of its own, by whichever
/// thread sends it. Once one can't be written, no more are.
#[derive(Debug)]
pub struct Output<W: ?Sized> {
    /// Why no more is written, if so.
    failed: Mutex<Option<io::Error>>,
    to: Mutex<W>,
}

impl<W: Write> Output<W> {
    /// Messages written to `to`.
    pub fn new(to: W) -> Self {
        Self {
            failed: Mutex::new(None),
            to: Mutex::new(to),
        }
    }

    /// What was written to.
    pub fn into_inner(self) -> W {
        self.to.into_inner().unwrap_or_else(PoisonError::into_inner)
    }
}

impl<W: Write + ?Sized> Output<W> {
    /// Writes `message`.
    pub fn send(&self, message: &Value) {
        self.send_line(message.to_string().into_bytes());
    }

    /// Writes `line`, a message of one line, which may lack its end.
    pub fn send_line(&self, mut line: Vec<u8>) {
        if line.last() != Some(&b'\n') {
            line.push(b'\n');
        }
        let mut to = self.to.lock().unwrap_or_else(PoisonError::into_inner);
        if self.has_failed() {
            return;
        }
        if let Err(e) = to.write_all(&line).and_then(|()| to.flush()) {
            *self.failure() = Some(e);
        }
    }

    /// Whether a message could not be written: nobody reads them.
    pub fn has_failed(&self) -> bool {
        self.failure().is_some()
    }

    /// Whether every message was written.
    ///
    /// # Errors
    ///
    /// Why one wasn't. (Said once.)
    pub fn finish(&self) -> io::Result<()> {
        self.failure().take().map_or(Ok(()), Err)
    }

    fn failure(&self) -> MutexGuard<'_, Option<io::Error>> {
        self.failed.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
