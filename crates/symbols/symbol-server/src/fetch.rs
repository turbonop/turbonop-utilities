//! Fetching: with the system's `curl`, one file, or many at once.

use std::fmt;
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

use turbonop_mmap::Mmap;

use crate::Location;

/// The largest file fetched (a debug file can be large; a server that
/// sends more is refused).
pub const MAX_FILE: u64 = 4 << 30;

/// The longest a fetch may take, in seconds.
const MAX_SECONDS: u32 = 900;

/// The most transfers one batch runs at once.
const PARALLEL: usize = 64;

/// Why a server's file wasn't had.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Missed {
    /// The server doesn't have it.
    NotThere,
    /// What it sent isn't what was asked for: how.
    Wrong(String),
    /// It couldn't be asked, or didn't answer, or what it sent couldn't be
    /// kept: whether it has the file isn't known.
    Failed(String),
}

impl fmt::Display for Missed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotThere => f.write_str("not there"),
            Self::Wrong(how) => f.write_str(how),
            Self::Failed(why) => write!(f, "not fetched: {why}"),
        }
    }
}

impl std::error::Error for Missed {}

/// A failure of the file system (or of starting `curl`) at `what`.
fn failed(what: impl fmt::Display) -> impl FnOnce(io::Error) -> Missed {
    move |e| Missed::Failed(format!("{what}: {e}"))
}

/// Fetches the file at `location`: into the cache, if it has a place there
/// (and returns it mapped), else into memory; with what `check` makes of it.
/// One that `check` says isn't what was asked for (why) isn't kept.
///
/// # Errors
///
/// If it isn't there, isn't what was asked for, or can't be fetched.
pub fn fetch<T>(
    location: &Location,
    check: impl Fn(&[u8]) -> Result<T, String>,
) -> Result<(Mmap, T), Missed> {
    fetch_within(location, MAX_FILE, check)
}

/// [`fetch`], of at most `most` bytes.
fn fetch_within<T>(
    location: &Location,
    most: u64,
    check: impl Fn(&[u8]) -> Result<T, String>,
) -> Result<(Mmap, T), Missed> {
    let Some(path) = &location.cached else {
        let mut bytes = Vec::new();
        download(&location.url, most, &mut bytes)?;
        return checked(Mmap::from(bytes), check);
    };
    let part = Part::beside(path)?;
    let file = std::fs::File::create(&part.0).map_err(failed(part.0.display()))?;
    download(&location.url, most, BufWriter::with_capacity(1 << 20, file))?;
    keep(&part, path, check)
}

/// `data` with what `check` makes of it.
fn checked<T>(data: Mmap, check: impl Fn(&[u8]) -> Result<T, String>) -> Result<(Mmap, T), Missed> {
    if data.is_empty() {
        return Err(Missed::Wrong("it is empty".to_string()));
    }
    let made = check(&data).map_err(Missed::Wrong)?;
    Ok((data, made))
}

/// A file being fetched, beside its place in the cache: put there when it is
/// complete and right (so a half-fetched file is never found), else removed.
struct Part(PathBuf);

impl Part {
    /// One for the cache's `path`, whose directory is made. (Named for this
    /// process and this fetch: two at once never share one.)
    fn beside(path: &Path) -> Result<Self, Missed> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        if let Some(directory) = path.parent() {
            std::fs::create_dir_all(directory).map_err(failed(directory.display()))?;
        }
        let next = NEXT.fetch_add(1, Ordering::Relaxed);
        let mut part = path.as_os_str().to_owned();
        part.push(format!(".{}.{next}.part", std::process::id()));
        Ok(Self(PathBuf::from(part)))
    }
}

impl Drop for Part {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Puts `part`, fetched, in its place in the cache, if `check` says it is
/// right.
fn keep<T>(
    part: &Part,
    path: &Path,
    check: impl Fn(&[u8]) -> Result<T, String>,
) -> Result<(Mmap, T), Missed> {
    let open = |path: &Path| open_kept(path).map_err(failed(path.display()));
    // (Not mapped while it is renamed, which Windows refuses.)
    let (data, made) = checked(open(&part.0)?, &check)?;
    drop(data);
    match std::fs::rename(&part.0, path) {
        Ok(()) => Ok((open(path)?, made)),
        // (Another has put it there meanwhile, and has it open: that one, if
        // it is right.)
        Err(e) => open(path)
            .and_then(|data| checked(data, &check))
            .map_err(|_| failed(path.display())(e)),
    }
}

/// Opens a file of the cache. (Windows refuses for the moment that another
/// fetch of it puts its own there: asked again, for up to a second.)
fn open_kept(path: &Path) -> std::io::Result<Mmap> {
    const SHARING_VIOLATION: i32 = 32;
    let mut tries = 0;
    loop {
        match Mmap::open_named(path) {
            Err(e)
                if cfg!(windows)
                    && tries < 100
                    && (e.kind() == std::io::ErrorKind::PermissionDenied
                        || e.raw_os_error() == Some(SHARING_VIOLATION)) =>
            {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            done => return done,
        }
    }
}

/// Whether `url` is of a server that can be asked.
fn is_web(url: &str) -> bool {
    url.starts_with("https://") || url.starts_with("http://")
}

fn not_web(url: &str) -> Missed {
    Missed::Failed(format!("not an HTTP address: {url}"))
}

/// `curl`, with what every fetch has.
fn curl() -> Command {
    let mut command = Command::new("curl");
    command
        .args([
            "--fail",
            "--silent",
            "--location",
            "--proto",
            "=https,http",
            "--proto-redir",
            "=https,http",
            "--max-redirs",
            "5",
            "--max-time",
            &MAX_SECONDS.to_string(),
            "--max-filesize",
            &MAX_FILE.to_string(),
            "--user-agent",
            concat!("turbonop/", env!("CARGO_PKG_VERSION")),
        ])
        .stdin(Stdio::null());
    command
}

/// Downloads `url`, of at most `most` bytes, to `to`. (Through this process,
/// so that what is sent compressed is bounded by what it is, too.)
fn download(url: &str, most: u64, mut to: impl Write) -> Result<(), Missed> {
    if !is_web(url) {
        return Err(not_web(url));
    }
    // (A `curl` built without zlib, as Windows 10's was, refuses the option:
    // nothing was asked yet.)
    match run(url, &["--compressed"], most, &mut to)? {
        Ended::BadOption => match run(url, &[], most, &mut to)? {
            Ended::BadOption => Err(Missed::Failed("curl is too old".to_string())),
            Ended::Well => Ok(()),
        },
        Ended::Well => Ok(()),
    }
}

/// How `curl` ended, but for a failure to fetch.
enum Ended {
    /// It fetched all of it.
    Well,
    /// It knows not every option it was given (its exit status 2).
    BadOption,
}

/// Runs `curl` for [`download`], with `options` besides every fetch's.
fn run(url: &str, options: &[&str], most: u64, to: &mut impl Write) -> Result<Ended, Missed> {
    let mut child = curl()
        .args(options)
        .args(["--show-error", "--output", "-", "--", url])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(failed("curl"))?;
    let mut copied = Ok(0);
    if let Some(out) = child.stdout.take() {
        // (One byte more than may come: there was more.)
        copied = io::copy(&mut out.take(most.saturating_add(1)), to);
        copied = copied.and_then(|n| to.flush().map(|()| n));
    }
    let too_large = copied.as_ref().is_ok_and(|&n| n > most);
    if too_large || copied.is_err() {
        let _ = child.kill();
    }
    let mut said = Vec::new();
    if let Some(errors) = child.stderr.take() {
        let _ = errors.take(4096).read_to_end(&mut said);
    }
    let status = child.wait().map_err(failed("curl"))?;
    if too_large {
        return Err(Missed::Failed(format!("it is over {most} bytes")));
    }
    copied.map_err(failed("keeping it"))?;
    if status.success() {
        return Ok(Ended::Well);
    }
    if status.code() == Some(2) {
        return Ok(Ended::BadOption);
    }
    // (`curl: (22) The requested URL returned error: 404`.)
    let said = String::from_utf8_lossy(&said);
    let said = said.lines().find(|l| l.starts_with("curl: ("));
    let said = said.and_then(|l| Some(l.split_once(") ")?.1.trim()));
    Err(match (status.code(), said) {
        (Some(22), Some(said)) if said.ends_with("404") || said.ends_with("410") => {
            Missed::NotThere
        }
        (_, Some(said)) => Missed::Failed(said.to_string()),
        (_, None) => Missed::Failed(format!("curl ended with {status}")),
    })
}

/// Fetches the file at every one of `locations` at once: what each got, in
/// order, as [`fetch`] would have one by one (`check` is given which it is).
///
/// One `curl` runs them all (`--parallel`), so transfers to a server share
/// its connections (HTTP/2 multiplexes them), and none waits for another.
/// A `curl` too old for that (before 7.75) has them fetched by separate
/// processes, many at once.
pub fn fetch_batch<T: Send>(
    locations: &[Location],
    check: impl Fn(usize, &[u8]) -> Result<T, String> + Sync,
) -> Vec<Result<(Mmap, T), Missed>> {
    if locations.len() > 1
        && let Some(got) = fetch_together(locations, &check)
    {
        return got;
    }
    fetch_each(locations, &check)
}

/// [`fetch_batch`] by separate `curl` processes, [`PARALLEL`] at once.
fn fetch_each<T: Send>(
    locations: &[Location],
    check: &(impl Fn(usize, &[u8]) -> Result<T, String> + Sync),
) -> Vec<Result<(Mmap, T), Missed>> {
    at_once(locations, PARALLEL, |i, location| {
        fetch(location, |data| check(i, data))
    })
}

/// What `work` makes of each of `items` (and which it is), in order, on
/// `threads` threads of their own: for work that mostly waits for a server.
/// The first are begun first.
pub fn at_once<I: Sync, T: Send>(
    items: &[I],
    threads: usize,
    work: impl Fn(usize, &I) -> T + Sync,
) -> Vec<T> {
    let next = AtomicUsize::new(0);
    let done = Mutex::new(Vec::with_capacity(items.len()));
    turbonop_par::on_threads(threads.clamp(1, items.len().max(1)), &|| {
        while let i = next.fetch_add(1, Ordering::Relaxed)
            && let Some(item) = items.get(i)
        {
            let made = work(i, item);
            done.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((i, made));
        }
    });
    let mut done = done.into_inner().unwrap_or_else(PoisonError::into_inner);
    done.sort_unstable_by_key(|&(i, _)| i);
    done.into_iter().map(|(_, made)| made).collect()
}

/// A string as a `curl` config file quotes it.
fn config_quoted(s: &str) -> String {
    let mut q = String::with_capacity(s.len() + 2);
    q.push('"');
    for c in s.chars() {
        match c {
            '"' => q.push_str("\\\""),
            '\\' => q.push_str("\\\\"),
            '\n' | '\r' | '\t' => q.push(' '),
            c => q.push(c),
        }
    }
    q.push('"');
    q
}

/// [`fetch_batch`] by one `curl --parallel`, if this `curl` can.
fn fetch_together<T: Send>(
    locations: &[Location],
    check: &(impl Fn(usize, &[u8]) -> Result<T, String> + Sync),
) -> Option<Vec<Result<(Mmap, T), Missed>>> {
    use fmt::Write as _;
    static BATCH: AtomicU64 = AtomicU64::new(0);
    let n = BATCH.fetch_add(1, Ordering::Relaxed);
    let scratch = std::env::temp_dir().join(format!("turbonop-fetch-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&scratch).ok()?;
    let _cleanup = RemoveOnDrop(scratch.clone());
    // Each transfer's output: beside its place in the cache, or in the
    // scratch directory. (Or why it has none.)
    let mut parts: Vec<Result<Part, Missed>> = Vec::with_capacity(locations.len());
    let mut config = String::new();
    let mut sent = Vec::new();
    for (i, location) in locations.iter().enumerate() {
        let part = match &location.cached {
            _ if !is_web(&location.url) => Err(not_web(&location.url)),
            Some(path) => Part::beside(path),
            None => Ok(Part(scratch.join(format!("{i}.part")))),
        };
        if let Ok(part) = &part {
            let output = config_quoted(&part.0.to_string_lossy());
            let _ = writeln!(config, "url = {}", config_quoted(&location.url));
            let _ = writeln!(config, "output = {output}");
            sent.push(i);
        }
        parts.push(part);
    }
    // How each ended: `Err`, until `curl` says otherwise.
    let mut ended: Vec<Result<(), Missed>> = locations
        .iter()
        .map(|_| Err(Missed::Failed("curl said nothing of it".to_string())))
        .collect();
    if !sent.is_empty() {
        let config_path = scratch.join("config");
        std::fs::write(&config_path, config).ok()?;
        let out = curl()
            .args([
                "--parallel",
                "--parallel-max",
                &PARALLEL.to_string(),
                "--write-out",
                "%{urlnum} %{http_code} %{exitcode}\\n",
                "--config",
            ])
            .arg(&config_path)
            .stderr(Stdio::null())
            .output()
            .ok()?;
        // (curl's "unknown option": too old for --parallel or %{exitcode}.)
        if out.status.code() == Some(2) || out.stdout.is_empty() {
            return None;
        }
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let mut fields = line.split_whitespace().map(str::parse::<usize>);
            let (Some(Ok(number)), Some(Ok(code)), Some(Ok(exit))) =
                (fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            let Some(&i) = sent.get(number) else { continue };
            ended[i] = match (exit, code) {
                (0, 200..300) => Ok(()),
                (_, 404 | 410) => Err(Missed::NotThere),
                (_, 400..) => Err(Missed::Failed(format!("HTTP error {code}"))),
                _ => Err(Missed::Failed(format!("curl's error {exit}"))),
            };
        }
    }
    let fetched: Vec<(usize, &Location, Result<Part, Missed>)> = locations
        .iter()
        .zip(parts)
        .zip(ended)
        .enumerate()
        .map(|(i, ((location, part), ended))| {
            (i, location, part.and_then(|part| ended.map(|()| part)))
        })
        .collect();
    // (Checked on every core: each check parses a file.)
    Some(turbonop_par::map(&fetched, 1, |(i, location, part)| {
        let part = part.as_ref().map_err(Clone::clone)?;
        match &location.cached {
            Some(path) => keep(part, path, |data| check(*i, data)),
            None => {
                let data = std::fs::read(&part.0).map_err(failed(part.0.display()))?;
                checked(Mmap::from(data), |data| check(*i, data))
            }
        }
    }))
}

/// Removes a directory, and what's in it, when dropped.
struct RemoveOnDrop(PathBuf);

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file that can't be opened for a moment, as while another fetch puts
    /// its own there, is waited for.
    #[cfg(windows)]
    #[test]
    fn a_file_being_replaced_is_waited_for() {
        use std::os::windows::fs::OpenOptionsExt;
        let name = format!("turbonop-symbol-server-busy-{}", std::process::id());
        let path = std::env::temp_dir().join(name);
        std::fs::write(&path, b"right").unwrap();
        let mut alone = std::fs::OpenOptions::new();
        let held = alone.read(true).share_mode(0).open(&path).unwrap();
        assert!(Mmap::open_named(&path).is_err());
        std::thread::scope(|s| {
            let opened = s.spawn(|| open_kept(&path).map(|data| data.len()));
            std::thread::sleep(std::time::Duration::from_millis(50));
            drop(held);
            assert_eq!(opened.join().unwrap().unwrap(), 5);
        });
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn only_web_addresses_are_fetched() {
        let any = |_: &[u8]| Ok(());
        let at = |url: &str| Location {
            url: url.into(),
            cached: None,
        };
        let both = [at("file:///etc/passwd"), at("-o/tmp/x")];
        for location in &both {
            assert!(matches!(fetch(location, any), Err(Missed::Failed(_))));
        }
        for got in fetch_batch(&both, |_, data| any(data)) {
            assert!(matches!(got, Err(Missed::Failed(_))));
        }
        assert!(fetch_batch(&[], |_, data| any(data)).is_empty());
        assert_eq!(config_quoted(r#"a"b\c"#), r#""a\"b\\c""#);
    }

    #[test]
    fn work_at_once_is_in_order() {
        let items: Vec<usize> = (0..1000).collect();
        for threads in [0, 1, 7, 50] {
            let made = at_once(&items, threads, |i, &item| (i, item * 2));
            assert!(made.into_iter().eq(items.iter().map(|&i| (i, i * 2))));
        }
        assert!(at_once(&[] as &[u8], 4, |_, _| ()).is_empty());
    }
}
