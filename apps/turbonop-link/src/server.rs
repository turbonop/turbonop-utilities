//! The warm link server (docs/turbonop-link-speed.md): a turbonop-link that stays,
//! keeping its links' inputs read (`turbonop_linker::inputs`), and links
//! for the turbonop_links that ask it. Its links are a full link's, run in it.
//!
//! The server listens on 127.0.0.1 only, on a port of the system's
//! choosing, and takes only requests that carry its token. Both are in a
//! file of the user's (`%LOCALAPPDATA%\turbonop-link\server`). A request is
//! the client's working directory, arguments, and the variables a link
//! reads; the answer is the link's output, error output and exit code, as
//! they come. Links run one at a time (each in its client's directory).

use std::ffi::OsString;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// A request's first bytes and version.
const MAGIC: &[u8; 8] = b"TLNKSRV1";
/// The variables a link reads that a request passes on.
const VARS: [&str; 5] = ["LIB", "PATH", "TURBOLINK_C2", "LINK", "_LINK_"];
/// The answer's frames: output, error output, exit code.
const OUT: u8 = 1;
const ERR: u8 = 2;
const EXIT: u8 = 3;
/// How long the server waits for a link before it ends.
const IDLE: Duration = Duration::from_secs(20 * 60);

/// The file that says where the server is: its port, token, process.
fn discovery() -> Option<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")?;
    Some(PathBuf::from(base).join("turbonop-link").join("server"))
}

/// A token of 128 bits from the system's random keys.
fn token() -> String {
    use std::hash::{BuildHasher, Hasher};
    let mut out = String::new();
    for i in 0..2u64 {
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u64(i ^ u64::from(std::process::id()));
        h.write_u128(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos()),
        );
        out.push_str(&format!("{:016x}", h.finish()));
    }
    out
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&u32::try_from(b.len()).unwrap_or(u32::MAX).to_le_bytes());
    out.extend_from_slice(b);
}

fn put_wide(out: &mut Vec<u8>, s: &std::ffi::OsStr) {
    let wide: Vec<u8> = s.encode_wide().flat_map(u16::to_le_bytes).collect();
    put_bytes(out, &wide);
}

fn get_u32(r: &mut impl Read) -> std::io::Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn get_bytes(r: &mut impl Read) -> std::io::Result<Vec<u8>> {
    let n = get_u32(r)? as usize;
    if n > 64 << 20 {
        return Err(std::io::Error::other("a request's string too long"));
    }
    let mut b = vec![0u8; n];
    r.read_exact(&mut b)?;
    Ok(b)
}

fn get_wide(r: &mut impl Read) -> std::io::Result<OsString> {
    let b = get_bytes(r)?;
    let wide: Vec<u16> = b
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    Ok(OsString::from_wide(&wide))
}

/// The link, in the server: its exit code, its output passed on as it
/// comes. `None` if there is no server, or it couldn't be reached or
/// stopped answering before its link's end (then a server is started for
/// the next link, and this one links itself).
pub fn link_in_server() -> Option<i32> {
    let path = discovery()?;
    let found = std::fs::read_to_string(&path).ok().and_then(|s| {
        let mut w = s.split_whitespace();
        let port: u16 = w.next()?.parse().ok()?;
        let token = w.next()?.to_owned();
        Some((port, token))
    });
    let Some((port, token)) = found else {
        start_server();
        return None;
    };
    let Ok(mut stream) = TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_millis(500),
    ) else {
        start_server();
        return None;
    };
    let mut req = MAGIC.to_vec();
    put_bytes(&mut req, token.as_bytes());
    put_wide(&mut req, std::env::current_dir().ok()?.as_os_str());
    let args: Vec<String> = std::env::args().skip(1).collect();
    req.extend_from_slice(&u32::try_from(args.len()).ok()?.to_le_bytes());
    for a in &args {
        put_bytes(&mut req, a.as_bytes());
    }
    let vars: Vec<(&str, OsString)> = VARS
        .iter()
        .filter_map(|&k| std::env::var_os(k).map(|v| (k, v)))
        .collect();
    req.extend_from_slice(&u32::try_from(vars.len()).ok()?.to_le_bytes());
    for (k, v) in &vars {
        put_bytes(&mut req, k.as_bytes());
        put_wide(&mut req, v);
    }
    stream.write_all(&req).ok()?;
    loop {
        let mut kind = [0u8; 1];
        stream.read_exact(&mut kind).ok()?;
        let data = get_bytes(&mut stream).ok()?;
        match kind[0] {
            OUT => {
                let mut o = std::io::stdout().lock();
                let _ = o.write_all(&data);
                let _ = o.flush();
            }
            ERR => {
                let mut e = std::io::stderr().lock();
                let _ = e.write_all(&data);
                let _ = e.flush();
            }
            EXIT => return Some(i32::from_le_bytes(data.get(..4)?.try_into().ok()?)),
            _ => return None,
        }
    }
}

/// Starts a server, on its own (it outlives this process).
///
/// Not spawned directly: a process this one creates inherits its
/// inheritable handles, among them the pipes its caller reads its output
/// from, and a caller reading to their end would wait for the server to
/// end. PowerShell's `Start-Process` creates the server inheriting
/// nothing; the PowerShell between holds the handles only while it runs.
fn start_server() {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let quoted = exe.to_string_lossy().replace('\'', "''");
    let _ = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command"])
        .arg(format!(
            "Start-Process -FilePath '{quoted}' -ArgumentList '{SERVE}' -WindowStyle Hidden"
        ))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();
}

/// A link: its arguments and environment variables to its exit code.
pub type Link = dyn Fn(Vec<String>, &dyn Fn(&str) -> Option<String>) -> i32;

/// A request: the client's working directory, arguments and variables.
type Request = (OsString, Vec<String>, Vec<(String, OsString)>);

/// The argument that makes turbonop-link a server.
pub const SERVE: &str = "--turbonop-link-server";

/// Serves links until it has been idle for `IDLE`, or has kept more input
/// bytes than `TURBOLINK_SERVER_MAX_GB` (default 32): then it ends, and
/// the next link starts a new one. `link` runs one link (its arguments and
/// variables) and gives its exit code.
pub fn serve(link: &Link) {
    turbonop_linker::inputs::keep_inputs();
    let max = std::env::var("TURBOLINK_SERVER_MAX_GB")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(32)
        << 30;
    let Some(path) = discovery() else { return };
    let Ok(listener) = TcpListener::bind(("127.0.0.1", 0)) else {
        return;
    };
    let Ok(addr) = listener.local_addr() else {
        return;
    };
    let token = token();
    // (Written beside its place and renamed into it: a client never reads
    // half of it.)
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let temp = path.with_extension(format!("{}", std::process::id()));
    let line = format!("{} {} {}\n", addr.port(), token, std::process::id());
    if std::fs::write(&temp, line.as_bytes()).is_err() || std::fs::rename(&temp, &path).is_err() {
        return;
    }
    let _ = listener.set_nonblocking(true);
    let mut last = Instant::now();
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(false);
                handle(stream, &token, link);
                last = Instant::now();
                if turbonop_linker::inputs::kept_bytes() > max {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if last.elapsed() > IDLE {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => break,
        }
    }
    // (The file names this server only while it serves.)
    if std::fs::read_to_string(&path).is_ok_and(|s| s == line) {
        let _ = std::fs::remove_file(&path);
    }
}

/// One request: the link, in the client's directory, with its variables,
/// its output sent back as it comes.
fn handle(mut stream: TcpStream, token: &str, link: &Link) {
    let request = (|| -> std::io::Result<Request> {
        let mut magic = [0u8; 8];
        stream.read_exact(&mut magic)?;
        if &magic != MAGIC || get_bytes(&mut stream)? != token.as_bytes() {
            return Err(std::io::Error::other("not a client of this server"));
        }
        let cwd = get_wide(&mut stream)?;
        let n = get_u32(&mut stream)?;
        let mut args = Vec::new();
        for _ in 0..n.min(1 << 20) {
            args.push(String::from_utf8(get_bytes(&mut stream)?).map_err(std::io::Error::other)?);
        }
        let n = get_u32(&mut stream)?;
        let mut vars = Vec::new();
        for _ in 0..n.min(64) {
            let k = String::from_utf8(get_bytes(&mut stream)?).map_err(std::io::Error::other)?;
            vars.push((k, get_wide(&mut stream)?));
        }
        Ok((cwd, args, vars))
    })();
    let Ok((cwd, args, vars)) = request else {
        return;
    };
    if std::env::set_current_dir(&cwd).is_err() {
        return;
    }
    let Ok(out) = stream.try_clone() else { return };
    let out = std::sync::Mutex::new(out);
    let send = move |kind: u8, data: &[u8]| {
        let mut frame = vec![kind];
        put_bytes(&mut frame, data);
        let _ = out
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .write_all(&frame);
    };
    let send = std::sync::Arc::new(send);
    let sink_send = std::sync::Arc::clone(&send);
    turbonop_linker::env::set_link(Some((
        vars.clone(),
        Box::new(move |s, data: &[u8]| {
            sink_send(
                if s == turbonop_linker::env::Stream::Out {
                    OUT
                } else {
                    ERR
                },
                data,
            );
        }),
    )));
    let var = |name: &str| {
        vars.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.to_string_lossy().into_owned())
    };
    let code = link(args, &var);
    turbonop_linker::env::set_link(None);
    send(EXIT, &code.to_le_bytes());
}
