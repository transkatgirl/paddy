//! Validated contact and key names ([`Name`]), and command-line key
//! references ([`KeyRef`]).

use serde::{Deserialize, Serialize};
use std::convert::Infallible;
use std::fmt;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::str::FromStr;

/// A username or keyname: one or more lowercase ASCII letters and digits.
///
/// Names become path components under the data directory, and only a `Name`
/// is ever joined to it. Parsing is the only constructor, so anything
/// unsafe (`..`, a separator, a hidden file) is rejected at the boundary:
/// the command line, a prompt, a directory listing, or `keys.toml`.
///
/// On Windows, so is a device name (see [`is_windows_device`]).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Name(String);

/// Whether `name` is a Windows device name: `con`, `prn`, `aux`, `nul`, or
/// `com` or `lpt` followed by one digit. Only checks lowercase alphanumeric
/// names, which the other names that Windows reserves aren't.
///
/// Windows reserves these in every directory: a path that ends in one is the
/// device, not a file, so nothing can be stored under it (what is written to
/// `nul` is lost).
fn is_windows_device(name: &str) -> bool {
    let numbered = |device: &str| {
        name.strip_prefix(device)
            .is_some_and(|rest| rest.len() == 1 && rest.as_bytes()[0].is_ascii_digit())
    };
    matches!(name, "con" | "prn" | "aux" | "nul") || numbered("com") || numbered("lpt")
}

/// Returns why `s` isn't a [`Name`], or `None` if it is one. The reason is
/// phrased to follow the name (or names) in an error message. With
/// `on_windows`, device names are rejected too (see [`is_windows_device`]).
fn why_not_a_name(s: &str, on_windows: bool) -> Option<&'static str> {
    let alphanumeric = !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    if !alphanumeric {
        Some("must be lowercase alphanumeric (a-z, 0-9)")
    } else if on_windows && is_windows_device(s) {
        Some(
            "must not be a Windows device name (con, prn, aux, nul, com0 to com9, lpt0 to \
             lpt9)",
        )
    } else {
        None
    }
}

impl TryFrom<String> for Name {
    /// A complete error message that quotes the string, for serde.
    type Error = String;

    fn try_from(s: String) -> Result<Name, String> {
        s.parse().map_err(|why| format!("the name {s:?} {why}"))
    }
}

impl From<Name> for String {
    fn from(name: Name) -> String {
        name.0
    }
}

impl FromStr for Name {
    /// The reason alone, phrased to follow the name (see
    /// [`why_not_a_name`]).
    type Err = String;

    fn from_str(s: &str) -> Result<Name, String> {
        match why_not_a_name(s, cfg!(windows)) {
            None => Ok(Name(s.to_string())),
            Some(why) => Err(why.to_string()),
        }
    }
}

impl Deref for Name {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<Path> for Name {
    fn as_ref(&self) -> &Path {
        self.0.as_ref()
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Formats as the bare string (`"alice"`), without the wrapper.
impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

/// A key given on the command line: a stored key (`username:keyname`) or the
/// path of a key file.
///
/// Anything not shaped like the former is the latter, so parsing never
/// fails; `./a:b` forces a path that looks like `user:key`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyRef {
    Stored { user: Name, key: Name },
    Path(PathBuf),
}

impl KeyRef {
    /// The rule for both names of a stored key, for error messages about an
    /// argument that isn't one. Mirrors the reasons in [`why_not_a_name`].
    pub const NAME_RULE: &'static str = if cfg!(windows) {
        "both must be lowercase alphanumeric, and not a Windows device name"
    } else {
        "both must be lowercase alphanumeric"
    };
}

impl FromStr for KeyRef {
    type Err = Infallible;

    fn from_str(s: &str) -> Result<KeyRef, Infallible> {
        let stored = s.split_once(':').and_then(|(user, key)| {
            Some(KeyRef::Stored {
                user: user.parse().ok()?,
                key: key.parse().ok()?,
            })
        });
        Ok(stored.unwrap_or_else(|| KeyRef::Path(PathBuf::from(s))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::KeysFile;

    fn name(s: &str) -> Name {
        s.parse().unwrap()
    }

    #[test]
    fn validates_names() {
        for valid in ["alice", "k1", "0"] {
            assert_eq!(&*name(valid), valid);
        }
        for invalid in [
            "", "Alice", "a-b", "a b", "café", ".hidden", "..", "a/b", "a\\b", "a:b",
        ] {
            let err = invalid.parse::<Name>().unwrap_err();
            assert!(err.contains("lowercase alphanumeric"), "{invalid:?}: {err}");
        }
        assert_eq!(
            format!("{} {:?}", name("alice"), name("alice")),
            "alice \"alice\""
        );
        assert_eq!(Name::try_from("k1".to_string()), Ok(name("k1")));
        assert_eq!(
            Name::try_from("K1".to_string()),
            Err("the name \"K1\" must be lowercase alphanumeric (a-z, 0-9)".to_string())
        );
        assert_eq!(String::from(name("k1")), "k1");
    }

    #[test]
    fn a_device_is_no_name_on_windows() {
        let devices = [
            "con", "prn", "aux", "nul", "com0", "com1", "com9", "lpt0", "lpt1", "lpt9",
        ];
        for device in devices {
            assert!(is_windows_device(device), "{device}");
            assert_eq!(why_not_a_name(device, false), None, "{device}");
            let why = why_not_a_name(device, true).unwrap();
            assert!(why.contains("Windows device name"), "{device}: {why}");
            // Every way a name is read applies the build target's rule.
            assert_eq!(device.parse::<Name>().is_ok(), !cfg!(windows), "{device}");
            let keys = toml::from_str::<KeysFile>(&format!("[send]\n{device} = 0\n"));
            assert_eq!(keys.is_ok(), !cfg!(windows), "{device}");
            let stored = format!("{device}:k1").parse::<KeyRef>().unwrap();
            assert_eq!(
                matches!(stored, KeyRef::Stored { .. }),
                !cfg!(windows),
                "{device}"
            );
        }
        for other in [
            "c", "co", "cons", "con1", "nul0", "null", "com", "com10", "comx", "lpt", "lpt12",
            "lptx", "1com", "aux1", "prn2", "k1", "alice",
        ] {
            assert!(!is_windows_device(other), "{other}");
            for on_windows in [false, true] {
                assert_eq!(why_not_a_name(other, on_windows), None, "{other}");
            }
        }
        // Invalid names get the alphanumeric reason on Windows too, even
        // ones that it treats as devices (`CON`, `nul.txt`).
        for on_windows in [false, true] {
            for invalid in ["", "CON", "nul.txt", "a b"] {
                let why = why_not_a_name(invalid, on_windows).unwrap();
                assert!(why.contains("lowercase alphanumeric"), "{invalid:?}: {why}");
            }
        }
        assert_eq!(KeyRef::NAME_RULE.contains("Windows"), cfg!(windows));
    }

    #[test]
    fn parses_key_references() {
        let parse = |s: &str| s.parse::<KeyRef>().unwrap();
        assert_eq!(
            parse("alice:k1"),
            KeyRef::Stored {
                user: name("alice"),
                key: name("k1")
            }
        );
        for path in ["alice", "./alice:k1", "alice:", "alice:k1:x", "/tmp/key"] {
            assert_eq!(parse(path), KeyRef::Path(PathBuf::from(path)), "{path}");
        }
    }
}
