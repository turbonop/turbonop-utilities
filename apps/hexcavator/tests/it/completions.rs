//! `hexcavator completions`: the scripts, in the shells they are for.

use std::process::{Command, Output};

/// `hexcavator completions <shell>`.
fn script(shell: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args(["completions", shell])
        .output()
        .unwrap()
}

#[test]
fn a_shell_without_a_script_is_a_mistake() {
    let out = script("cmd");
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("no script for 'cmd'"));
}

/// (Not on Windows, where `bash` may be a Linux machine's, nor on a machine
/// without it.)
#[cfg(unix)]
#[test]
fn bash_completes_commands_and_options() {
    let script = String::from_utf8(script("bash").stdout).unwrap();
    let complete = |words: &str| {
        let text = format!(
            "{script}\nCOMP_WORDS=({words}); COMP_CWORD=$((${{#COMP_WORDS[@]}} - 1))\n\
             _hexcavator\necho \"${{COMPREPLY[*]}}\""
        );
        let out = Command::new("bash").args(["-c", &text]).output().ok()?;
        let error = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success() && error.is_empty(), "{error}");
        Some(String::from_utf8(out.stdout).unwrap())
    };
    let Some(commands) = complete("hexcavator sym") else {
        return;
    };
    assert_eq!(commands, "symbols symbolize\n");
    assert_eq!(complete("hexcavator dump p").unwrap(), "pdb\n");
    assert_eq!(
        complete("hexcavator dump pdb a --look").unwrap(),
        "--lookup\n"
    );
    assert_eq!(complete("hexcavator info --js").unwrap(), "--json\n");
    // What isn't a command or an option is a file, the shell's to complete.
    assert_eq!(complete("hexcavator info a").unwrap(), "\n");
}

#[cfg(windows)]
#[test]
fn powershell_completes_commands_and_options() {
    let test = r"
        $ErrorActionPreference = 'Stop'
        & $env:HEXCAVATOR completions powershell | Out-String | Invoke-Expression
        foreach ($line in 'hexcavator sym', 'hexcavator dump p',
                'hexcavator dump pdb a.pdb --look', 'hexcavator info --js',
                'hexcavator info a.exe --js') {
            $found = (TabExpansion2 $line $line.Length).CompletionMatches.CompletionText
            $found -join ' '
        }";
    let out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", test])
        .env("HEXCAVATOR", env!("CARGO_BIN_EXE_hexcavator"))
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines,
        ["symbols symbolize", "pdb", "--lookup", "--json", "--json"],
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
