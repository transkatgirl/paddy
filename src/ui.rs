//! Terminal interaction: warnings, prompts, and the external editor.

use anyhow::{Context, Result, bail};
use std::fmt::Display;
use std::io::{self, BufRead, Write};
use std::path::Path;
use std::process::Command;

pub fn warn(msg: impl Display) {
    eprintln!("warning: {msg}");
}

pub fn plural<'a, N: PartialEq + From<u8>>(n: N, one: &'a str, many: &'a str) -> &'a str {
    if n == N::from(1) { one } else { many }
}

/// Formats `rows` as aligned table lines: columns are joined by `gap`, those
/// indexed in `right` are right-aligned, and trailing whitespace is trimmed.
pub fn table<const N: usize>(rows: &[[String; N]], gap: &str, right: &[usize]) -> Vec<String> {
    let mut widths = [0usize; N];
    for row in rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    rows.iter()
        .map(|row| {
            let cells: Vec<String> = (0..N)
                .map(|i| {
                    let (cell, width) = (&row[i], widths[i]);
                    if right.contains(&i) {
                        format!("{cell:>width$}")
                    } else {
                        format!("{cell:<width$}")
                    }
                })
                .collect();
            cells.join(gap).trim_end().to_string()
        })
        .collect()
}

/// Prompts on stderr and reads a line from stdin. Returns `None` at EOF.
pub fn prompt_line(prompt: &str) -> Result<Option<String>> {
    eprint!("{prompt}");
    io::stderr().flush()?;
    let mut line = String::new();
    if io::stdin().lock().read_line(&mut line)? == 0 {
        eprintln!();
        return Ok(None);
    }
    Ok(Some(line.trim_end_matches(['\n', '\r']).to_string()))
}

/// Asks a yes/no question; anything but "y"/"yes" (including EOF) is no.
pub fn confirm(question: &str) -> Result<bool> {
    let answer = prompt_line(&format!("{question} [y/N] "))?;
    Ok(matches!(
        answer
            .as_deref()
            .map(|a| a.trim().to_ascii_lowercase())
            .as_deref(),
        Some("y" | "yes")
    ))
}

const DEFAULT_EDITOR: &str = if cfg!(windows) { "notepad" } else { "vi" };

/// Builds the command that opens `path` in `editor`. `editor` is a shell
/// command line (a program and any leading arguments, shell-quoted where
/// they contain spaces), so it is run by `sh -c`. `path` is passed as a
/// positional parameter, not interpolated, so it needs no quoting.
#[cfg(unix)]
fn editor_command(editor: &str, path: &Path) -> Command {
    let mut command = Command::new("sh");
    command
        .arg("-c")
        .arg(format!("{editor} \"$@\""))
        // `$0`. The path is `$1`.
        .arg("sh")
        .arg(path);
    command
}

/// Builds the command that opens `path` in `editor`. `editor` is a `cmd`
/// command line (a program and any leading arguments, double-quoted where
/// they contain spaces), run as `cmd /S /C "<editor> "<path>""`.
///
/// With `/S`, `cmd` strips the first and last quote of what follows `/C` and
/// runs the rest, hence the outer pair. `path` has quotes of its own, which
/// no character valid in a Windows path can close. The line is passed with
/// `raw_arg`, as normal argument quoting would escape it again.
#[cfg(windows)]
fn editor_command(editor: &str, path: &Path) -> Command {
    use std::ffi::OsString;
    use std::os::windows::process::CommandExt;

    let mut line = OsString::from(format!("\"{editor} \""));
    line.push(path);
    line.push("\"\"");
    let mut command = Command::new("cmd");
    command.raw_arg("/S /C").raw_arg(line);
    command
}

/// Opens `path` in the first of `$VISUAL` and `$EDITOR` that isn't blank, or
/// else in [`DEFAULT_EDITOR`]. The value is a shell command, as git treats
/// the same variables (see [`editor_command`]).
fn open_editor(path: &Path) -> Result<()> {
    let editor = ["VISUAL", "EDITOR"]
        .into_iter()
        .filter_map(|var| std::env::var(var).ok())
        .find(|v| !v.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_EDITOR.to_string());
    let status = editor_command(&editor, path)
        .status()
        .with_context(|| format!("could not run editor {editor:?}"))?;
    if !status.success() {
        bail!("editor {editor:?} exited with {status}");
    }
    Ok(())
}

/// Opens `path` in the editor, again after each parse error, until it parses
/// as `T`. Returns `None` if the user declines to retry.
pub fn edit_toml<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    loop {
        open_editor(path)?;
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("could not read {}", path.display()))?;
        match toml::from_str::<T>(&text) {
            Ok(value) => return Ok(Some(value)),
            Err(e) => {
                eprintln!("error: {} is not valid:\n{e}", path.display());
                if !confirm("Reopen the editor?")? {
                    warn(format!("{} was left invalid", path.display()));
                    return Ok(None);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_word_goes_with_its_count() {
        assert_eq!(plural(1u64, "cell", "cells"), "cell");
        for n in [0usize, 2, 21] {
            assert_eq!(plural(n, "has", "have"), "have", "{n}");
        }
    }

    #[test]
    fn tables_line_up_their_columns() {
        let rows = [
            ["k1", "4.29 GB", "1.02% used"],
            ["backup", "100 kB", ""],
            ["é", "9 B", "next offset 0"],
        ]
        .map(|row| row.map(str::to_string));
        assert_eq!(
            table(&rows, "  ", &[1]),
            [
                "k1      4.29 GB  1.02% used",
                "backup   100 kB",
                "é           9 B  next offset 0",
            ]
        );
        assert_eq!(
            table(&rows[1..], " ", &[]),
            ["backup 100 kB", "é      9 B    next offset 0"]
        );
        assert!(table::<2>(&[], "  ", &[]).is_empty());
    }
}
