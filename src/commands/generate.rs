use crate::cli::{GenerateArgs, KindArgs};
use crate::entropy::{self, CpuRng, Entropy};
use crate::fsutil::{TempFile, ensure_absent};
use crate::pad::check_usable_size;
use crate::quality;
use crate::store::{Contact, KeyKind, KeyRef, Name};
use crate::transfer::{begin_export, copy_key};
use crate::units::format_size;
use anyhow::{Context, Result, bail};
use std::io::{BufWriter, Write};
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};

const DEFAULT_SIZE: u64 = 256_000_000;

#[derive(Debug, PartialEq, Eq)]
enum Target {
    Stored {
        user: Name,
        key: Name,
        export: Option<PathBuf>,
    },
    Export(PathBuf),
}

/// Interprets the two optional positionals. A lone argument that isn't a
/// valid username:keyname is an export path, or an error if it looks like
/// one was meant.
fn resolve_target(target: Option<KeyRef>, export: Option<PathBuf>) -> Result<Target> {
    match (target, export) {
        (None, _) => {
            bail!("give a USERNAME:KEYNAME to store the key under, an EXPORT_PATH, or both")
        }
        (Some(KeyRef::Stored { user, key }), export) => Ok(Target::Stored { user, key, export }),
        (Some(KeyRef::Path(path)), Some(_)) => {
            bail!(
                "{path:?} is not a valid USERNAME:KEYNAME ({})",
                KeyRef::NAME_RULE
            )
        }
        (Some(KeyRef::Path(path)), None) => {
            let looks_like_key = path
                .to_str()
                .is_some_and(|s| s.contains(':') && !s.contains(['/', '\\', '.']));
            if looks_like_key {
                bail!(
                    "{path:?} is not a valid USERNAME:KEYNAME ({}). To export to a file of \
                     this name, give ./{}",
                    KeyRef::NAME_RULE,
                    path.display()
                );
            }
            Ok(Target::Export(path))
        }
    }
}

/// The flag for `kind`, with a leading space, to append to a suggested
/// command. Empty if `kind` is that command's `default`.
fn kind_flag(kind: KeyKind, default: KeyKind) -> String {
    if kind == default {
        String::new()
    } else {
        format!(" {}", KindArgs::flag(kind))
    }
}

pub fn run(mut args: GenerateArgs) -> Result<()> {
    let target = resolve_target(args.target.take(), args.export.take())?;
    let asked = args.kind.kind();
    let checksum = !args.no_checksum;

    match target {
        Target::Stored { user, key, export } => {
            // `--no-checksum` needs no check of its own: clap requires
            // `--armor` with it.
            if args.armor && export.is_none() {
                bail!(
                    "--armor is for the copy that is written to EXPORT_PATH: give one after \
                     {user}:{key}. A stored key is always raw"
                );
            }
            let kind = asked.unwrap_or(KeyKind::Send);
            let contact = Contact::open(&user)?;
            // Fail now, rather than after generating the key, if it couldn't
            // be stored or exported.
            let dest = contact.new_key_path(kind, &key)?;
            let mut exporting = export.as_deref().map(begin_export).transpose()?;

            let (mut raw, written) = generate_raw(&args, &dest)?;
            // Copied before the key is stored, where it could be used, and
            // persisted only after: a key that couldn't be stored isn't
            // exported.
            if let Some(copy) = &mut exporting {
                copy_key(raw.file(), copy, args.armor, checksum)?;
            }
            contact.lock_keys()?.install(kind, &key, raw)?;
            eprintln!(
                "stored {} {kind} key {}:{key}",
                format_size(written),
                contact.name
            );
            let armor = if args.armor { " --armor" } else { "" };
            if let Some(copy) = exporting {
                copy.persist().with_context(|| {
                    // `keys export` defaults to a sending key.
                    let flag = kind_flag(kind, KeyKind::Send);
                    format!(
                        "the key was stored but not exported. Export it with `paddy keys {} \
                         export {key} <path>{armor}{flag}`",
                        contact.name
                    )
                })?;
            }
            if let Some(path) = export {
                // `keys import` defaults to a receiving key.
                let their_kind = kind.other();
                let flag = kind_flag(their_kind, KeyKind::Recv);
                eprintln!(
                    "exported to {}. The other party imports it as a {their_kind} key with:\n  \
                     paddy keys <username> import {key} {}{armor}{flag}",
                    path.display(),
                    path.display(),
                );
            }
        }
        Target::Export(path) => {
            if let Some(kind) = asked {
                let flag = KindArgs::flag(kind);
                bail!(
                    "{flag} is for a stored key: give a USERNAME:KEYNAME. A key that is only \
                     written to a file ({}) becomes a sending or a receiving key when it is \
                     imported",
                    path.display()
                );
            }
            ensure_absent(&path)?;
            let (mut raw, written) = generate_raw(&args, &path)?;
            if args.armor {
                let mut copy = begin_export(&path)?;
                copy_key(raw.file(), &mut copy, true, checksum)?;
                copy.persist()?;
                raw.destroy().with_context(|| {
                    format!(
                        "the key was written to {}, but a temporary raw copy beside it may not \
                         have been erased",
                        path.display()
                    )
                })?;
            } else {
                raw.persist()?;
            }
            eprintln!("wrote {} key to {}", format_size(written), path.display());
        }
    }
    Ok(())
}

/// Generates and tests the raw key. Returns it in a temporary file beside
/// `dest`, with its size in bytes. Errors if it fails the tests (see
/// [`quality::check_key`]).
fn generate_raw(args: &GenerateArgs, dest: &Path) -> Result<(TempFile, u64)> {
    let (size, stop_at_eof) = match args.size {
        Some(size) => (size.get(), false),
        // Without `--size`, a source that ends early (a pipe) gives a
        // shorter key instead of an error.
        None => (DEFAULT_SIZE, true),
    };
    check_usable_size(size)?;

    let rate_limit = args.rate_limit.map(NonZeroU64::get);
    let mut source = match &args.entropy_file {
        Some(path) => Entropy::device(path, rate_limit)?,
        // No fallback to the OS generator: it stretches a small seed with a
        // cipher, so a key made from it would be that cipher's keystream, not
        // a one-time pad.
        None => match CpuRng::detect() {
            Ok(rng) => Entropy::cpu(rng, rate_limit),
            Err(why) => bail!(
                "{why}. A key is made only from true randomness: give a hardware random \
                 number generator with --entropy-file"
            ),
        },
    };

    let mut raw = TempFile::beside(dest)?;

    eprintln!(
        "generating {} key from {}...",
        format_size(size),
        source.describe()
    );
    let written = {
        let mut out = BufWriter::with_capacity(1 << 20, raw.file());
        let written = entropy::generate(&mut source, size, stop_at_eof, &mut out)?;
        out.flush()?;
        written
    };
    check_usable_size(written).context("the entropy source ended too soon")?;
    if written < size {
        eprintln!(
            "the entropy source ended: the key is {} ({written} bytes)",
            format_size(written)
        );
    }

    quality::check_key(raw.file(), args.skip_tests)?;
    Ok((raw, written))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn positional_disambiguation() {
        let s = |v: &str| Some(v.parse::<KeyRef>().unwrap());
        let p = |v: &str| Some(PathBuf::from(v));
        let stored = |export: Option<PathBuf>| Target::Stored {
            user: "alice".parse().unwrap(),
            key: "k1".parse().unwrap(),
            export,
        };

        assert_eq!(resolve_target(s("alice:k1"), None).unwrap(), stored(None));
        assert_eq!(
            resolve_target(s("pad.key"), None).unwrap(),
            Target::Export(PathBuf::from("pad.key"))
        );
        assert_eq!(
            resolve_target(s("./a:b"), None).unwrap(),
            Target::Export(PathBuf::from("./a:b"))
        );
        assert_eq!(
            resolve_target(s("alice:k1"), p("out.key")).unwrap(),
            stored(p("out.key"))
        );
        assert!(resolve_target(s("Alice:k1"), None).is_err());
        assert!(resolve_target(s("pad.key"), p("out.key")).is_err());
        assert!(resolve_target(None, None).is_err());
    }
}
