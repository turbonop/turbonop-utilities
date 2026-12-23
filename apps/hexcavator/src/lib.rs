//! The `hexcavator` command-line driver, as a library: [`run`] runs one command
//! (`hexcavator size ...` is `run(&["size", ...])`). The binary is a thin
//! `main` around it; the fuzzer drives every command through it.

#[cfg(test)]
use turbonop_global_alloc as _;

#[macro_use]
mod out;
mod about;
mod at;
mod batch;
mod budget;
mod commands;
mod data;
mod deps;
mod diff;
mod disasm;
mod dump;
mod dwarf;
mod export;
mod findings;
mod futures;
mod generics;
mod info;
mod init;
mod lines;
mod linkerlog;
mod ltcg;
mod mcp;
mod options;
mod panics;
mod part;
mod pdb;
mod recommend;
mod refs;
mod relocations;
mod resources;
mod security;
mod serve;
mod signature;
mod size;
mod symbolize;
mod symbols;
mod types;
mod vtables;

use std::path::PathBuf;
use std::process::ExitCode;

use turbonop_explore::Session;
use turbonop_macho::SliceChoice;

/// hexcavator's own options, wherever they are among a command's.
#[derive(Default)]
struct Global {
    /// `--cache <path>`: the last given.
    cache: Option<PathBuf>,
    /// `--arch <name>`: the last given (a universal file's image to read).
    slice: SliceChoice,
    /// `--symbol-server`, `--debuginfod`, `--symbol-cache`.
    servers: turbonop_program::server::Servers,
}

/// A symbol-server option at `a` (`--symbol-server <url>` or
/// `--symbol-server=<url>`, and `--debuginfod`, `--symbol-cache`) and its
/// value, taking it from `it` if it is the next argument.
fn server_option<'a>(
    a: &str,
    it: &mut impl Iterator<Item = &'a String>,
) -> Result<Option<(&'static str, String)>, String> {
    for option in ["--symbol-server", "--debuginfod", "--symbol-cache"] {
        if a == option {
            let v = it
                .next()
                .filter(|v| !v.is_empty())
                .ok_or_else(|| format!("{option}: expected a value"))?;
            return Ok(Some((option, v.clone())));
        }
        if let Some(v) = a.strip_prefix(option).and_then(|r| r.strip_prefix('=')) {
            if v.is_empty() {
                return Err(format!("{option}: expected a value"));
            }
            return Ok(Some((option, v.to_string())));
        }
    }
    Ok(None)
}

/// `args` without hexcavator's own options (any before a `--`), and those
/// options.
fn global_options(args: &[String]) -> Result<(Vec<String>, Global), String> {
    let mut rest = Vec::with_capacity(args.len());
    let mut global = Global::default();
    let mut arch = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--" {
            rest.push(a.clone());
            rest.extend(it.cloned());
            break;
        }
        if let Some(path) = a.strip_prefix("--cache=") {
            global.cache = Some(PathBuf::from(path));
        } else if a == "--cache" {
            let path = it.next().ok_or("--cache: expected a file or directory")?;
            global.cache = Some(PathBuf::from(path));
        } else if let Some((option, value)) = server_option(a, &mut it)? {
            let s = &mut global.servers;
            match option {
                "--symbol-server" => s.symbol_servers.push(value),
                "--debuginfod" => s.debuginfod.push(value),
                _ => s.cache = Some(PathBuf::from(value)),
            }
        } else if let Some(name) = a.strip_prefix("--arch=") {
            arch = Some(name.to_string());
        } else if a == "--arch" {
            let name = it.next().ok_or("--arch: expected an architecture's name")?;
            arch = Some(name.clone());
        } else {
            rest.push(a.clone());
        }
    }
    if global
        .cache
        .as_ref()
        .is_some_and(|p| p.as_os_str().is_empty())
    {
        return Err("--cache: expected a file or directory".into());
    }
    if let Some(name) = &arch {
        global.slice = arch_option(name)?;
    }
    Ok((rest, global))
}

/// The universal files' image `--arch <name>` chooses.
fn arch_option(name: &str) -> Result<SliceChoice, String> {
    SliceChoice::named(name).ok_or_else(|| {
        let known: Vec<String> = SliceChoice::names().collect();
        format!(
            "--arch: no architecture named '{name}' (the names are {})",
            known.join(", ")
        )
    })
}

/// Runs the command `args` names (without the program's name), with
/// hexcavator's own options (`--cache`, `--arch`, the symbol servers') anywhere
/// among them. The process is taken to end after it: what the command is
/// done with (a program's symbols, its files' mappings) is left for the
/// exit to reclaim.
pub fn run(args: &[String]) -> ExitCode {
    run_as(args, true)
}

/// [`run`], for a process that runs many commands (the fuzzer): what each
/// command is done with is freed, its files closed, before the next.
pub fn run_in_process(args: &[String]) -> ExitCode {
    run_as(args, false)
}

fn run_as(args: &[String], one_shot: bool) -> ExitCode {
    let (args, global) = match global_options(args) {
        Ok(x) => x,
        Err(e) => {
            ereport!("hexcavator: {e}");
            return ExitCode::from(options::MISUSED);
        }
    };
    turbonop_program::cache::set_file(global.cache);
    // Servers given here; else the environment's (if any).
    let mut servers = global.servers;
    if servers.is_empty() {
        let env = turbonop_program::server::Servers::from_env();
        servers.symbol_servers = env.symbol_servers;
        servers.debuginfod = env.debuginfod;
        servers.cache = servers.cache.or(env.cache);
    }
    turbonop_program::server::set_servers(servers);
    // (A server runs many commands: nothing is left for its exit.)
    if one_shot && !commands::is_server(&args) {
        out::one_shot();
    }
    commands::run(
        &args,
        &Session::new(global.slice),
        commands::Caller::CommandLine,
    )
}

/// Runs the command `args` names, for a server: one of those that answer
/// once. `writes`: whether it may write a file.
fn command(args: &[String], session: &Session, writes: bool) -> ExitCode {
    commands::run(args, session, commands::Caller::Server { writes })
}

/// Every command's name, in the order `hexcavator help` lists them (for the
/// fuzzer, which asks each).
pub fn command_names() -> impl Iterator<Item = &'static str> {
    commands::names()
}

/// Where a command takes the program it reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProgramPlace {
    /// Right after its name, of so many words.
    First(usize),
    /// After what else it is given.
    Last,
}

/// Where the command that `args` begin with takes the program it reads
/// (within: `None` if it needs none, as `help`); `None` if no command
/// is named so, or it reads something else (for `cargo hexcavator`, which
/// puts there the program it built).
pub fn program_place(args: &[String]) -> Option<Option<ProgramPlace>> {
    commands::program_place(args)
}

/// What `hexcavator serve` answers `requests` (lines of JSON) with, in a
/// process that does other things too (the fuzzer). No symbol server is
/// asked for anything.
pub fn serve_in_process(requests: &[u8]) -> Vec<u8> {
    prepare_to_serve();
    let output = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    // (Neither reading memory nor writing to it fails.)
    let _ = serve::serve(requests, &output, SliceChoice::default());
    let mut output = output
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    std::mem::take(&mut *output)
}

/// [`serve_in_process`], for `hexcavator mcp`.
pub fn mcp_in_process(requests: &[u8]) -> Vec<u8> {
    prepare_to_serve();
    let mut output = Vec::new();
    let _ = mcp::serve(requests, &mut output, &Session::default());
    output
}

fn prepare_to_serve() {
    turbonop_program::cache::keep_in_memory(true);
    turbonop_program::server::set_servers(turbonop_program::server::Servers::default());
}
