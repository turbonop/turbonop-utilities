//! Which arguments are cargo's, and which hexcavator's.

use hexcavator::ProgramPlace;

/// The options of `cargo build` that take a value.
const WITH_VALUE: &[&str] = &[
    "--package",
    "-p",
    "--bin",
    "--example",
    "--test",
    "--bench",
    "--profile",
    "--target",
    "--features",
    "--manifest-path",
    "--target-dir",
    "--config",
];

/// Those that take none.
const FLAGS: &[&str] = &[
    "--lib",
    "--release",
    "--all-features",
    "--no-default-features",
    "--locked",
    "--offline",
    "--frozen",
];

/// The command line, told apart.
#[derive(Debug, PartialEq, Eq)]
pub struct Arguments {
    /// What `cargo build` is given.
    pub cargo: Vec<String>,
    /// hexcavator's command, and what it is given.
    pub command: Vec<String>,
    /// Where among them the program goes, if the command reads one.
    pub place: Option<ProgramPlace>,
}

impl Arguments {
    /// Reads `args`: what follows `cargo hexcavator`.
    pub fn parse(args: &[String]) -> Result<Self, String> {
        let mut cargo = Vec::new();
        let mut command = Vec::new();
        let mut it = args.iter();
        while let Some(a) = it.next() {
            if a == "--" {
                // (hexcavator's: what to compare with.)
                command.push(a.clone());
                command.extend(it.cloned());
                break;
            }
            let name = a.split_once('=').map_or(a.as_str(), |(name, _)| name);
            if FLAGS.contains(&a.as_str()) || (name != a && WITH_VALUE.contains(&name)) {
                cargo.push(a.clone());
            } else if WITH_VALUE.contains(&a.as_str()) {
                let value = it.next().ok_or_else(|| format!("{a} needs a value"))?;
                cargo.extend([a.clone(), value.clone()]);
            } else {
                command.push(a.clone());
            }
        }
        let first = command.first().ok_or("no command")?;
        let place = hexcavator::program_place(&command)
            .ok_or_else(|| format!("'{first}' isn't a command that reads a program"))?;
        Ok(Self {
            cargo,
            command,
            place,
        })
    }
}

/// `command` with `program` at `place`.
pub fn with_program(mut command: Vec<String>, place: ProgramPlace, program: String) -> Vec<String> {
    let at = match place {
        ProgramPlace::First(words) => words,
        ProgramPlace::Last => {
            let base = command.iter().position(|a| a == "--");
            base.unwrap_or(command.len())
        }
    };
    command.insert(at.min(command.len()), program);
    command
}

#[cfg(test)]
mod tests {
    use super::*;

    fn split(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_string).collect()
    }

    fn told_apart(line: &str) -> (String, String) {
        let args = Arguments::parse(&split(line)).unwrap();
        let place = args.place.unwrap();
        (
            args.cargo.join(" "),
            with_program(args.command, place, "APP".into()).join(" "),
        )
    }

    #[test]
    fn cargos_and_hexcavators() {
        for (line, cargo, hexcavator) in [
            ("size", "", "size APP"),
            (
                "size --release -d crates --bin app -n 0",
                "--release --bin app",
                "size APP -d crates -n 0",
            ),
            (
                "--profile=dist types --layout app::T --features a,b",
                "--profile=dist --features a,b",
                "types APP --layout app::T",
            ),
            (
                "size -p app -- old/app --release",
                "-p app",
                "size APP -- old/app --release",
            ),
            (
                "disasm app::main --config profile.release.debug=true",
                "--config profile.release.debug=true",
                "disasm APP app::main",
            ),
            ("dump dwarf --release", "--release", "dump dwarf APP"),
            ("diff --release old/app", "--release", "diff old/app APP"),
            ("budget limits.json", "", "budget limits.json APP"),
        ] {
            assert_eq!(
                told_apart(line),
                (cargo.to_string(), hexcavator.to_string()),
                "{line}"
            );
        }
    }

    #[test]
    fn no_program() {
        let args = Arguments::parse(&split("help size")).unwrap();
        assert_eq!((args.place, args.command), (None, split("help size")));
        for line in ["--release", "sizes", "serve", "linkerlog x", "size --bin"] {
            assert!(Arguments::parse(&split(line)).is_err(), "{line}");
        }
    }
}
