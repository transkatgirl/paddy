use crate::cli::KeysCmd;
use crate::message::{CELL_LEN, cell_offset};
use crate::pad::{check_usable_size, key_size, usable_size};
use crate::quality;
use crate::store::{Contact, KeyKind, KeysFile, Name};
use crate::transfer::{export_key, import_key};
use crate::ui::{self, plural};
use crate::units::format_size;
use anyhow::{Context, Result, bail};
use std::path::Path;

pub fn run(username: &Name, cmd: KeysCmd) -> Result<()> {
    let contact = Contact::open(username)?;
    match cmd {
        KeysCmd::List => list(&contact),
        KeysCmd::Edit => edit(&contact),
        KeysCmd::Import {
            keyname,
            path,
            armor,
            kind,
            skip_tests,
        } => {
            let kind = kind.kind().unwrap_or(KeyKind::Recv);
            import(&contact, kind, &keyname, &path, armor, skip_tests)
        }
        KeysCmd::Export {
            keyname,
            path,
            armor,
            no_checksum,
            kind,
        } => {
            let kind = kind.kind().unwrap_or(KeyKind::Send);
            let src = contact.existing_key(kind, &keyname)?;
            let destroyed = export_key(&src, &path, armor, !no_checksum)?;
            eprintln!("exported {kind} key {keyname} to {}", path.display());
            if destroyed > 0 {
                ui::warn(destroyed_pad_warning(destroyed));
            }
            Ok(())
        }
        KeysCmd::Rename { old, new, kind } => rename(&contact, &old, &new, kind.kind()),
        KeysCmd::Delete { keyname, kind, yes } => delete(&contact, &keyname, kind.kind(), yes),
    }
}

fn destroyed_pad_warning(destroyed: u64) -> String {
    format!(
        "{destroyed} {cells} of this key ({}) {have} been erased after use, and {are} zeros in \
         the copy too. The copy can't decrypt the messages that used them, and `keys import` \
         discards it unless it is given --skip-tests",
        format_size(destroyed.saturating_mul(CELL_LEN as u64)),
        cells = plural(destroyed, "cell", "cells"),
        have = plural(destroyed, "has", "have"),
        are = plural(destroyed, "is", "are"),
    )
}

fn list(contact: &Contact) -> Result<()> {
    let keys = contact.load_keys()?;
    for kind in KeyKind::ALL {
        let names = contact.list_keys(kind)?;
        println!(
            "{} keys:",
            if kind == KeyKind::Send {
                "Sending"
            } else {
                "Receiving"
            }
        );
        if names.is_empty() {
            println!("  (none)");
            continue;
        }
        let rows: Vec<[String; 3]> = names
            .iter()
            .map(|name| {
                let size = key_size(&contact.key_path(kind, name)).unwrap_or(0);
                // Recorded in cells; shown in bytes, as `--offset` takes them.
                let status = match (kind, keys.get(kind, name).map(cell_offset)) {
                    (KeyKind::Send, Some(used)) => usage(size, used),
                    (KeyKind::Recv, Some(next)) => format!("next offset {next}"),
                    (KeyKind::Send, None) => "usage not recorded".to_string(),
                    (KeyKind::Recv, None) => "next offset not recorded".to_string(),
                };
                [name.to_string(), format_size(size), status]
            })
            .collect();
        // Right-align sizes so that their units line up.
        for line in ui::table(&rows, "  ", &[1]) {
            println!("  {line}");
        }
    }
    Ok(())
}

/// The `keys list` status of a sending key of `size` bytes with `used` bytes
/// on record. A record past the end of the key (hand-edited, say) shows as
/// fully used, with the recorded offset noted.
fn usage(size: u64, used: u64) -> String {
    let usable = usable_size(size);
    let spent = used.min(usable);
    let pct = if usable == 0 {
        100.0
    } else {
        spent as f64 / usable as f64 * 100.0
    };
    let pct = if spent > 0 && pct < 0.01 {
        "<0.01".to_string()
    } else {
        format!("{pct:.2}")
    };
    let past = if used > usable {
        format!("; the recorded offset, {used}, is past the end of the key")
    } else {
        String::new()
    };
    format!(
        "{pct}% used ({} remaining{past})",
        format_size(usable - spent)
    )
}

fn edit(contact: &Contact) -> Result<()> {
    let _lock = contact.lock_for_editing()?;
    if let Some(keys) = ui::edit_toml::<KeysFile>(&contact.keys_path())? {
        for (kind, name) in keys.orphans(contact) {
            ui::warn(format!(
                "keys.toml has an entry for {name:?}, but there is no {kind} key with that name"
            ));
        }
    }
    Ok(())
}

fn import(
    contact: &Contact,
    kind: KeyKind,
    keyname: &Name,
    path: &Path,
    armored: bool,
    skip_tests: bool,
) -> Result<()> {
    let dest = contact.new_key_path(kind, keyname)?;
    let (mut new, checked) = import_key(path, &dest, armored)?;
    // A block that lost its checksum line reads the same as one written
    // without it, so report that the key went unchecked.
    if armored && !checked {
        eprintln!(
            "{} has no checksum line: the key was not checked for copying errors",
            path.display()
        );
    }

    let size = new
        .file()
        .metadata()
        .context("could not read the imported key")?
        .len();
    check_usable_size(size).with_context(|| format!("{} can't be imported", path.display()))?;
    quality::check_key(new.file(), skip_tests)?;
    contact.lock_keys()?.install(kind, keyname, new)?;
    eprintln!(
        "imported {kind} key {keyname} for {} ({})",
        contact.name,
        format_size(size)
    );
    Ok(())
}

fn resolve_kind(contact: &Contact, keyname: &Name, asked: Option<KeyKind>) -> Result<KeyKind> {
    if let Some(kind) = asked {
        return Ok(kind);
    }
    match (
        contact.has_key(KeyKind::Send, keyname),
        contact.has_key(KeyKind::Recv, keyname),
    ) {
        (true, true) => bail!(
            "{} has both a sending and a receiving key named {keyname:?}: give --sending or \
             --receiving",
            contact.name
        ),
        (true, false) => Ok(KeyKind::Send),
        (false, true) => Ok(KeyKind::Recv),
        (false, false) => bail!("{} has no key named {keyname:?}", contact.name),
    }
}

fn rename(contact: &Contact, old: &Name, new: &Name, asked: Option<KeyKind>) -> Result<()> {
    let mut keys = contact.lock_keys()?;
    let kind = resolve_kind(contact, old, asked)?;
    keys.rename(kind, old, new)?;
    eprintln!("renamed {kind} key {old} to {new}");
    Ok(())
}

fn delete(contact: &Contact, keyname: &Name, asked: Option<KeyKind>, yes: bool) -> Result<()> {
    let kind = resolve_kind(contact, keyname, asked)?;
    // Fail on a missing key before prompting.
    contact.existing_key(kind, keyname)?;
    if !yes
        && !ui::confirm(&format!(
            "Erase and delete {kind} key {keyname} for {}? This cannot be undone.",
            contact.name
        ))?
    {
        bail!("cancelled");
    }
    contact.lock_keys()?.delete(kind, keyname)?;
    eprintln!("deleted {kind} key {keyname}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_is_never_shown_as_more_than_all_used() {
        // 31 whole cells, and 256 bytes that no message can use.
        let size = 32_000;
        let cells = |cells: u32| usage(size, cell_offset(cells));
        assert_eq!(cells(0), "0.00% used (31.7 kB remaining)");
        assert_eq!(cells(1), "3.23% used (30.7 kB remaining)");
        assert_eq!(cells(30), "96.77% used (1.02 kB remaining)");
        assert_eq!(cells(31), "100.00% used (0 B remaining)");
        for (past, offset) in [(32, 32_768u64), (40, 40_960), (u32::MAX, 4_398_046_510_080)] {
            assert_eq!(
                cells(past),
                format!(
                    "100.00% used (0 B remaining; the recorded offset, {offset}, is past the \
                     end of the key)"
                )
            );
        }

        // Nonzero usage never rounds down to 0.00%.
        assert_eq!(
            usage(1_000_000_000, cell_offset(1)),
            "<0.01% used (999 MB remaining)"
        );
        // Less than one cell: no usable pad.
        assert_eq!(usage(1000, 0), "100.00% used (0 B remaining)");
        assert_eq!(
            usage(1000, cell_offset(1)),
            "100.00% used (0 B remaining; the recorded offset, 1024, is past the end of the key)"
        );
    }
}
