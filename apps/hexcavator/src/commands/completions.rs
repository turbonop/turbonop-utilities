//! `hexcavator completions`: a shell's script that completes commands and
//! their options, from the same table as the parser and the help.
//!
//! Each script holds the table as data and one small function that reads it.
//! What isn't a command or an option is a file: the shell's own completion.

use std::fmt::Write as _;

use turbonop_explore::Session;

use super::{COMMANDS, Command};
use crate::options::{self, Arguments, OptionSpec, Outcome, value};
use crate::out;

pub(super) const ABOUT: &str = "\
Prints a script that has a shell complete Hexcavator's commands and their
options: for bash, zsh, fish, or powershell. To have it in every session:

  bash        hexcavator completions bash > \\
                ~/.local/share/bash-completion/completions/hexcavator
  zsh         hexcavator completions zsh > _hexcavator, in a directory of
              $fpath
  fish        hexcavator completions fish > \\
                ~/.config/fish/completions/hexcavator.fish
  powershell  in $PROFILE:
              hexcavator completions powershell | Out-String |
                Invoke-Expression";

/// What every command takes (see [`super::COMMON`]).
pub(super) static COMMON_OPTIONS: &[OptionSpec] = &[
    value(&["cache"], "<path>", "keep an index of symbols there"),
    value(&["arch"], "<name>", "the image of a universal file to read"),
    value(&["symbol-server"], "<url>", "a symbol server (SSQP)"),
    value(&["debuginfod"], "<url>", "a debuginfod server"),
    value(&["symbol-cache"], "<dir>", "where to keep what is fetched"),
];

/// A completion: what is typed, and what it does.
type Word = (String, &'static str);

impl Command {
    /// Its options, as they are typed, with their help.
    fn completions(&self) -> impl Iterator<Item = Word> {
        self.options()
            .into_iter()
            .chain(COMMON_OPTIONS.iter().copied())
            .map(|o| (o.typed(), o.help))
            .chain([("--help".to_string(), "how it is used, and its options")])
    }
}

/// The first words of commands' names, each once: of two-word names'
/// alone (`dump` of `dump pdb` is a command too), without a description.
fn first_words() -> Vec<Word> {
    let mut out: Vec<Word> = Vec::new();
    for c in COMMANDS {
        let (word, summary) = match c.name.split_once(' ') {
            Some((first, _)) => (first, ""),
            None => (c.name, c.summary),
        };
        match out.iter_mut().find(|(w, _)| w == word) {
            Some(known) if known.1.is_empty() => known.1 = summary,
            Some(_) => {}
            None => out.push((word.to_string(), summary)),
        }
    }
    out
}

/// Two-word names: the first, the second, and what the command does.
fn second_words() -> impl Iterator<Item = (&'static str, Word)> {
    COMMANDS.iter().filter_map(|c| {
        let (first, second) = c.name.split_once(' ')?;
        Some((first, (second.to_string(), c.summary)))
    })
}

/// `words`, without what they do, separated by spaces.
fn spaced(words: impl IntoIterator<Item = Word>) -> String {
    let words: Vec<String> = words.into_iter().map(|(w, _)| w).collect();
    words.join(" ")
}

/// Every first word that begins two-word names, once, with its seconds.
fn families() -> Vec<(&'static str, Vec<Word>)> {
    let mut out: Vec<(&str, Vec<Word>)> = Vec::new();
    for (first, second) in second_words() {
        match out.iter_mut().find(|(f, _)| *f == first) {
            Some((_, seconds)) => seconds.push(second),
            None => out.push((first, vec![second])),
        }
    }
    out
}

fn bash() -> String {
    let mut out = String::from(
        "# bash completion for hexcavator\n_hexcavator() {\n    \
         local word=\"${COMP_WORDS[COMP_CWORD]}\" words=\"\"\n    \
         local first=\"${COMP_WORDS[1]}\" second=\"${COMP_WORDS[2]}\"\n    \
         COMPREPLY=()\n    \
         if [[ $COMP_CWORD -eq 1 ]]; then\n",
    );
    let _ = writeln!(out, "        words=\"{}\"", spaced(first_words()));
    out.push_str("    elif [[ $word == -* ]]; then\n        case \"$first $second\" in\n");
    // (Two-word names before the one-word names that begin them.)
    let (two, one): (Vec<&Command>, Vec<&Command>) =
        COMMANDS.iter().partition(|c| c.name.contains(' '));
    for (c, rest) in two
        .into_iter()
        .map(|c| (c, ""))
        .chain(one.into_iter().map(|c| (c, " *")))
    {
        let name = c.name.replace(' ', "\\ ");
        let rest = rest.replace(' ', "\\ ");
        let _ = writeln!(
            out,
            "            {name}{rest}) words=\"{}\" ;;",
            spaced(c.completions())
        );
    }
    out.push_str(
        "        esac\n    elif [[ $COMP_CWORD -eq 2 ]]; then\n        case \"$first\" in\n",
    );
    for (first, seconds) in families() {
        let _ = writeln!(out, "            {first}) words=\"{}\" ;;", spaced(seconds));
    }
    out.push_str(
        "        esac\n    fi\n    \
         [[ -n $words ]] && COMPREPLY=($(compgen -W \"$words\" -- \"$word\"))\n    \
         return 0\n}\n\
         complete -o bashdefault -o default -F _hexcavator hexcavator hexcavator.exe\n",
    );
    out
}

/// `text` in single quotes, a quote in it written as `escaped`.
fn quoted(text: &str, escaped: &str) -> String {
    format!("'{}'", text.replace('\'', escaped))
}

fn zsh() -> String {
    // (`_describe`'s items: the word, a colon, and what it does.)
    let items = |words: &mut dyn Iterator<Item = Word>| {
        let items: Vec<String> = words
            .map(|(w, about)| quoted(&format!("{}:{about}", w.replace(':', "\\:")), "'\\''"))
            .collect();
        items.join(" ")
    };
    let mut out = String::from(
        "#compdef hexcavator\n_hexcavator() {\n    local -a items\n    \
         if (( CURRENT == 2 )); then\n",
    );
    let _ = writeln!(
        out,
        "        items=({})",
        items(&mut first_words().into_iter())
    );
    out.push_str(
        "        _describe 'command' items\n        return\n    fi\n    \
         if [[ $words[CURRENT] == -* ]]; then\n        case \"$words[2] $words[3]\" in\n",
    );
    for two in [true, false] {
        for c in COMMANDS.iter().filter(|c| c.name.contains(' ') == two) {
            let rest = if two { "" } else { "\\ *" };
            let _ = writeln!(
                out,
                "            {}{rest}) items=({}) ;;",
                c.name.replace(' ', "\\ "),
                items(&mut c.completions())
            );
        }
    }
    out.push_str(
        "        esac\n        _describe -o 'option' items\n        return\n    fi\n    \
         if (( CURRENT == 3 )); then\n        case \"$words[2]\" in\n",
    );
    for (first, seconds) in families() {
        let _ = writeln!(
            out,
            "            {first}) items=({}) ;;",
            items(&mut seconds.into_iter())
        );
    }
    out.push_str(
        "        esac\n        (( $#items )) && _describe 'command' items\n    fi\n    \
         _files\n}\n\
         if [[ $funcstack[1] == _hexcavator ]]; then\n    _hexcavator \"$@\"\nelse\n    \
         compdef _hexcavator hexcavator\nfi\n",
    );
    out
}

fn fish() -> String {
    let quote = |s: &str| quoted(&s.replace('\\', "\\\\"), "\\'");
    let mut out = String::from(
        "# fish completion for hexcavator\n\
         function __hexcavator_words\n    \
         set -l words (commandline -opc)\n    \
         test (count $words) -eq $argv[1]; or return 1\n    \
         test $argv[1] -eq 1; or test \"$words[2]\" = \"$argv[2]\"\n\
         end\n\
         function __hexcavator_command\n    \
         set -l words (commandline -opc)\n    \
         set -l two \"$words[2] $words[3]\"\n",
    );
    let two: Vec<String> = COMMANDS
        .iter()
        .filter(|c| c.name.contains(' '))
        .map(|c| quote(c.name))
        .collect();
    let _ = writeln!(
        out,
        "    if contains -- \"$two\" {}\n        \
         test \"$two\" = \"$argv\"\n    else\n        \
         test \"$words[2]\" = \"$argv\"\n    end\nend",
        two.join(" ")
    );
    let mut line = |condition: &str, what: &str, about: &str| {
        let _ = writeln!(
            out,
            "complete -c hexcavator -n {} {what} -d {}",
            quote(condition),
            quote(about)
        );
    };
    for (word, about) in first_words() {
        line("__hexcavator_words 1", &format!("-f -a {word}"), about);
    }
    for (first, (second, about)) in second_words() {
        line(
            &format!("__hexcavator_words 2 {first}"),
            &format!("-a {second}"),
            about,
        );
    }
    for c in COMMANDS {
        let condition = format!("__hexcavator_command {}", c.name);
        for o in c.options().iter().chain(COMMON_OPTIONS) {
            let kind = if o.names[0].len() == 1 { "-s" } else { "-l" };
            let value = if o.value.is_empty() { "" } else { " -r" };
            line(&condition, &format!("{kind} {}{value}", o.names[0]), o.help);
        }
        line(&condition, "-l help", "how it is used, and its options");
    }
    out
}

fn powershell() -> String {
    let items = |words: &mut dyn Iterator<Item = Word>| {
        let items: Vec<String> = words
            .map(|(w, about)| {
                // (A tooltip can't be empty.)
                let about = if about.is_empty() { &w } else { about };
                format!("@({}, {})", quoted(&w, "''"), quoted(about, "''"))
            })
            .collect();
        // (The comma: one pair is a list of one, not a list of two words.)
        let one = if items.len() == 1 { "," } else { "" };
        format!("{one}{}", items.join(","))
    };
    let mut out = String::from(
        "# PowerShell completion for hexcavator\n\
         Register-ArgumentCompleter -Native -CommandName hexcavator, hexcavator.exe -ScriptBlock {\n    \
         param($word, $line, $cursor)\n    \
         $before = @($line.CommandElements | Where-Object { $_.Extent.EndOffset -lt $cursor } |\n        \
         ForEach-Object { $_.Extent.Text })\n    \
         $first = $before[1]\n    \
         $items = @()\n    \
         if ($before.Count -le 1) {\n",
    );
    let _ = writeln!(
        out,
        "        $items = {}",
        items(&mut first_words().into_iter())
    );
    out.push_str(
        "    } elseif ($word -like '-*') {\n        $items = @(switch (\"$first $($before[2])\") {\n",
    );
    for (c, first) in COMMANDS.iter().map(|c| (c, !c.name.contains(' '))) {
        if !first {
            let _ = writeln!(
                out,
                "            {} {{ {}; break }}",
                quoted(c.name, "''"),
                items(&mut c.completions())
            );
        }
    }
    for c in COMMANDS.iter().filter(|c| !c.name.contains(' ')) {
        let _ = writeln!(
            out,
            "            {{ $_ -like {} }} {{ {}; break }}",
            quoted(&format!("{} *", c.name), "''"),
            items(&mut c.completions())
        );
    }
    out.push_str(
        "        })\n    } elseif ($before.Count -eq 2) {\n        $items = @(switch ($first) {\n",
    );
    for (first, seconds) in families() {
        let _ = writeln!(
            out,
            "            {} {{ {} }}",
            quoted(first, "''"),
            items(&mut seconds.into_iter())
        );
    }
    out.push_str(
        "        })\n    }\n    \
         $items | Where-Object { $_ -and $_[0] -like \"$word*\" } | ForEach-Object {\n        \
         [System.Management.Automation.CompletionResult]::new(\n            \
         $_[0], $_[0], 'ParameterValue', $_[1])\n    }\n}\n",
    );
    out
}

/// What makes a shell's script.
type Script = fn() -> String;

/// The shells, and what makes each one's script.
static SHELLS: &[(&str, Script)] = &[
    ("bash", bash),
    ("zsh", zsh),
    ("fish", fish),
    ("powershell", powershell),
];

pub(super) fn run(args: &Arguments, _: &Session) -> Outcome {
    let shell = args.one("shell")?;
    let Some((_, script)) = SHELLS.iter().find(|(name, _)| *name == shell) else {
        return Err(options::misused(format!(
            "no script for '{shell}': bash, zsh, fish, or powershell"
        )));
    };
    Ok(out::print(script().as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every script has every command, and every option of each.
    #[test]
    fn scripts_have_every_command_and_option() {
        for &(shell, script) in SHELLS {
            let script = script();
            for c in COMMANDS {
                for word in c.name.split(' ') {
                    assert!(script.contains(word), "{shell}: {}", c.name);
                }
                for o in c.options() {
                    let typed = match shell {
                        "fish" if o.names[0].len() == 1 => format!("-s {}", o.names[0]),
                        "fish" => format!("-l {}", o.names[0]),
                        _ => o.typed(),
                    };
                    assert!(script.contains(&typed), "{shell}: {} {typed}", c.name);
                }
            }
        }
    }

    /// The common options are those that help describes.
    #[test]
    fn common_options_are_in_help() {
        for o in COMMON_OPTIONS {
            assert!(super::super::COMMON.contains(&format!("\n  {} ", o.typed())));
        }
        let described = super::super::COMMON.matches("\n  --").count();
        assert_eq!(described, COMMON_OPTIONS.len());
    }
}
