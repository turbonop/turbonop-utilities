//! `cargo hexcavator <command>`: builds the package's program, as `cargo
//! build` would with the same options, and runs `hexcavator <command>` on
//! it.

mod arguments;
mod build;

use std::process::ExitCode;

use turbonop_global_alloc as _;

use arguments::Arguments;

/// `hexcavator`'s own: a mistake in the command line, and what couldn't be
/// done.
const MISUSED: u8 = 2;
const FAILED: u8 = 3;

const USAGE: &str = "\
Builds a Rust program and asks Hexcavator about it.

usage: cargo hexcavator <command> [cargo's options] [the command's options] ...

  cargo hexcavator size --release -d crates       where its bytes go, by crate
  cargo hexcavator generics --release             by generic function
  cargo hexcavator panics --release               what its panics cost
  cargo hexcavator futures                        its async functions' futures
  cargo hexcavator types --layout app::State      a type's layout
  cargo hexcavator disasm --release app::main     a function's code
  cargo hexcavator size --release -- old/app      against another build
  cargo hexcavator diff --release old/app         every difference from it

The command is any of hexcavator's that reads a program (`cargo hexcavator
help` lists them), and is given the program built where it takes one.

cargo's options are those of `cargo build` that choose what to build, and how:
  --package <name>, -p <name>   --bin <name>   --example <name>
  --test <name>   --bench <name>   --lib   --release   --profile <name>
  --target <triple>   --features <names>   --all-features
  --no-default-features   --manifest-path <path>   --target-dir <path>
  --config <setting>   --locked   --offline   --frozen
A package with several programs needs --bin to say which. A library is read if
it is a dynamic one (cdylib or dylib).

Release builds have no debug information unless asked for: with it, more is
known (types, source lines, inlined functions):
  cargo hexcavator size --release --config profile.release.debug=true";

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    // (Cargo runs it with its name as the first.)
    if args.first().is_some_and(|a| a == "hexcavator") {
        args.remove(0);
    }
    let help = ["-h", "-help", "--help"];
    if args.first().is_none_or(|a| help.contains(&a.as_str())) {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let args = match Arguments::parse(&args) {
        Ok(args) => args,
        Err(e) => {
            eprintln!("cargo hexcavator: {e}\n\n`cargo hexcavator --help` says how it is used.");
            return ExitCode::from(MISUSED);
        }
    };
    let Some(place) = args.place else {
        // (`help`, `version`: nothing to build.)
        return hexcavator::run(&args.command);
    };
    match build::program(&args.cargo) {
        Ok(program) => hexcavator::run(&arguments::with_program(args.command, place, program)),
        Err(e) => {
            eprintln!("cargo hexcavator: {e}");
            ExitCode::from(FAILED)
        }
    }
}
