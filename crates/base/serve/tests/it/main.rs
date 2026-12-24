//! The plumbing, by a program of the tests' own: what is asked of it, and
//! what it answers.

use turbonop_global_alloc as _;

mod mcp;
mod requests;

use std::io::{BufReader, PipeReader, PipeWriter, Write};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Duration;

use serde_json::Value;

/// A client's end of a server that runs on another thread: what it sends is
/// read as it is sent, and what it is answered is heard as it is written.
pub struct Client {
    to: Option<PipeWriter>,
    from: Receiver<Value>,
}

/// Where a server under test writes: whole messages, to its [`Client`].
pub struct ToClient(Sender<Value>);

impl Write for ToClient {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        // (One write a message: two threads' never mix.)
        assert_eq!(bytes.iter().filter(|&&b| b == b'\n').count(), 1);
        let message = serde_json::from_slice(bytes).expect("a message is JSON");
        let sent = self.0.send(message);
        sent.map_err(|_| std::io::ErrorKind::BrokenPipe)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A client, and its server's input and output.
pub fn connect() -> (Client, BufReader<PipeReader>, ToClient) {
    let (input, to) = std::io::pipe().unwrap();
    let (output, from) = channel();
    let client = Client { to: Some(to), from };
    (client, BufReader::new(input), ToClient(output))
}

impl Client {
    pub fn send(&mut self, line: &str) {
        self.send_bytes(line.as_bytes());
    }

    pub fn send_bytes(&mut self, line: &[u8]) {
        let to = self.to.as_mut().expect("the input is open");
        to.write_all(line).unwrap();
        to.write_all(b"\n").unwrap();
    }

    /// The next message, which must come.
    pub fn next(&self) -> Value {
        let next = self.from.recv_timeout(Duration::from_secs(60));
        next.expect("an answer")
    }

    /// That no message is there.
    pub fn nothing(&self) {
        assert_eq!(self.from.try_recv().ok(), None);
    }

    /// Ends the input.
    pub fn end(&mut self) {
        self.to = None;
    }

    /// Every message until the server ends.
    pub fn rest(&self) -> Vec<Value> {
        self.from.iter().collect()
    }
}
