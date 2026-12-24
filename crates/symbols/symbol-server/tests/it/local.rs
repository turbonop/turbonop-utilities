//! A symbol server on this machine, for the tests (turbonop-symbolize's and
//! turbonop-program's too): nothing is asked of the network.

use std::io::{BufRead, BufReader, Write};
use std::net::{Shutdown, TcpListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Serves `files` (URL path to bytes), and 404 for anything else; at
/// `/error/<code>`, that. Returns its URL and a count of requests.
pub fn server(files: Vec<(String, Vec<u8>)>) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let hits = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&hits);
    let files = Arc::new(files);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            counted.fetch_add(1, Ordering::Relaxed);
            let files = Arc::clone(&files);
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                // (The rest of the request's head.)
                loop {
                    let mut h = String::new();
                    if reader.read_line(&mut h).unwrap() <= 2 {
                        break;
                    }
                }
                let path = line.split(' ').nth(1).unwrap_or("");
                let found = files.iter().find(|(p, _)| p.eq_ignore_ascii_case(path));
                let (status, body) = match (found, path.strip_prefix("/error/")) {
                    (Some((_, body)), _) => ("200 OK".to_string(), &body[..]),
                    (None, Some(code)) => (format!("{code} Error"), &[][..]),
                    (None, None) => ("404 Not Found".to_string(), &[][..]),
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(body);
                // (Closed once the client has: else what it hasn't read yet may
                // be lost to it, as a connection reset.)
                let _ = stream.shutdown(Shutdown::Write);
                let _ = std::io::copy(&mut reader, &mut std::io::sink());
            });
        }
    });
    (url, hits)
}
