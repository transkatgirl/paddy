//! On-disk state, kept under `~/paddy/`:
//!
//! ```text
//! ~/paddy/<username>/card.toml
//! ~/paddy/<username>/keys.toml
//! ~/paddy/<username>/send/<keyname>
//! ~/paddy/<username>/recv/<keyname>
//! ```
//!
//! Name validation and command-line key references are in `name`.

mod name;

pub use name::{KeyRef, Name};

use crate::fsutil::{
    self, TempFile, create_private_dir_all, destroy_if_leftover, ensure_absent, has_temp_name,
    is_temp_in_use, write_atomic,
};
use crate::pad::destroy_key;
use crate::ui;
use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

/// Environment variable naming a data directory to use instead of `~/paddy`.
const DIR_ENV: &str = "PADDY_DIR";

fn root() -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os(DIR_ENV).filter(|d| !d.is_empty()) {
        return Ok(PathBuf::from(dir));
    }
    let home = std::env::home_dir()
        .ok_or_else(|| anyhow!("could not find your home directory: set {DIR_ENV}"))?;
    Ok(home.join("paddy"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyKind {
    Send,
    Recv,
}

impl KeyKind {
    pub const ALL: [KeyKind; 2] = [KeyKind::Send, KeyKind::Recv];

    /// The kind that the other party holds this key as.
    pub fn other(self) -> KeyKind {
        match self {
            KeyKind::Send => KeyKind::Recv,
            KeyKind::Recv => KeyKind::Send,
        }
    }

    fn dir_name(self) -> &'static str {
        match self {
            KeyKind::Send => "send",
            KeyKind::Recv => "recv",
        }
    }
}

impl fmt::Display for KeyKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            KeyKind::Send => "sending",
            KeyKind::Recv => "receiving",
        })
    }
}

/// A contact's card: the top-level entries of `card.toml`, sorted by name.
/// The standard fields are optional; any other entry is a custom field.
#[derive(Serialize, Deserialize, Default, Debug, Clone, PartialEq)]
#[serde(transparent)]
pub struct Card(toml::Table);

impl Card {
    /// Standard field names, in prompt and display order.
    pub const STANDARD_FIELDS: [&'static str; 4] = ["Name", "AKA", "Pronouns", "Description"];

    /// Returns a field's value as display text: a string verbatim, any other
    /// value in TOML syntax.
    pub fn get(&self, field: &str) -> Option<String> {
        self.0.get(field).map(|value| match value {
            toml::Value::String(text) => text.clone(),
            other => other.to_string(),
        })
    }

    pub fn set(&mut self, field: &str, value: &str) {
        self.0
            .insert(field.to_string(), toml::Value::String(value.to_string()));
    }

    /// Returns every field as (name, display text): the standard fields
    /// present, in their order, then the custom fields, sorted by name.
    pub fn fields(&self) -> Vec<(&str, String)> {
        let custom = self
            .0
            .keys()
            .map(String::as_str)
            .filter(|field| !Self::STANDARD_FIELDS.contains(field));
        Self::STANDARD_FIELDS
            .into_iter()
            .chain(custom)
            .filter_map(|field| Some((field, self.get(field)?)))
            .collect()
    }
}

/// The contents of `keys.toml`: per-key offsets in cells (see `pad::cell_offset`), so
/// an entry of 3 is byte 3072 of the key. A `u32` reaches the end of the
/// largest key.
///
/// [`LockedKeys::install`] gives every new key an entry of 0.
///
/// - `send`: the next unused cell of each sending key. A key with no entry
///   is not treated as unused: `encrypt` refuses it.
/// - `recv`: where the next sequential message is expected for each
///   receiving key: just past the latest message received, of either format.
///   A key with no entry expects it at the start of the key.
///
/// Unknown fields are an error: otherwise a misnamed table (`[sent]`, say)
/// would parse as empty and its offsets be lost on the next save. So is an
/// entry whose key isn't a valid [`Name`].
#[derive(Serialize, Deserialize, Default, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct KeysFile {
    #[serde(default)]
    send: BTreeMap<Name, u32>,
    #[serde(default)]
    recv: BTreeMap<Name, u32>,
}

impl KeysFile {
    fn map(&self, kind: KeyKind) -> &BTreeMap<Name, u32> {
        match kind {
            KeyKind::Send => &self.send,
            KeyKind::Recv => &self.recv,
        }
    }

    fn map_mut(&mut self, kind: KeyKind) -> &mut BTreeMap<Name, u32> {
        match kind {
            KeyKind::Send => &mut self.send,
            KeyKind::Recv => &mut self.recv,
        }
    }

    /// Returns a key's entry: an offset in cells.
    pub fn get(&self, kind: KeyKind, key: &Name) -> Option<u32> {
        self.map(kind).get(key).copied()
    }

    /// Sets a key's entry, or removes it with `None`. Private: changes go
    /// through [`LockedKeys`], which saves them in a crash-safe order.
    fn set(&mut self, kind: KeyKind, key: &Name, value: Option<u32>) {
        let map = self.map_mut(kind);
        match value {
            Some(v) => {
                map.insert(key.clone(), v);
            }
            None => {
                map.remove(key);
            }
        }
    }

    /// Returns the entries that have no key file.
    pub fn orphans(&self, contact: &Contact) -> Vec<(KeyKind, Name)> {
        KeyKind::ALL
            .into_iter()
            .flat_map(|kind| {
                self.map(kind)
                    .keys()
                    .filter(move |name| !contact.has_key(kind, name))
                    .map(move |name| (kind, name.clone()))
            })
            .collect()
    }
}

pub struct Contact {
    pub name: Name,
    dir: PathBuf,
}

impl Contact {
    fn locate(name: &Name) -> Result<Contact> {
        Ok(Contact {
            name: name.clone(),
            dir: root()?.join(name),
        })
    }

    pub fn exists(name: &Name) -> Result<bool> {
        Ok(Self::locate(name)?.dir.is_dir())
    }

    pub fn open(name: &Name) -> Result<Contact> {
        let contact = Self::locate(name)?;
        if !contact.dir.is_dir() {
            bail!("no contact named {name:?} (see `paddy contacts list`)");
        }
        Ok(contact)
    }

    pub fn create(name: &Name, card: &Card) -> Result<Contact> {
        let contact = Self::locate(name)?;
        if contact.dir.exists() {
            bail!("a contact named {name:?} already exists");
        }
        // Also creates the root and contact directories, equally private.
        for kind in KeyKind::ALL {
            create_private_dir_all(&contact.kind_dir(kind))?;
        }
        contact.save_card(card)?;
        contact.save_keys(&KeysFile::default())?;
        Ok(contact)
    }

    /// Deletes this contact: destroys every key (see
    /// [`Contact::destroy_keys`]), then removes its directory. Errors, with
    /// nothing deleted, if another run is adding a key for the contact.
    ///
    /// The contact's lock is held until the directory is gone, so that a run
    /// waiting for it to install a new key then finds no contact. Released
    /// sooner, the lock would let that run put its key into a directory
    /// about to be removed, where the key would be deleted without being
    /// destroyed.
    ///
    /// If the contact is a symbolic link, only the link is deleted, with a
    /// warning: the keys behind it are left intact.
    pub fn delete(self) -> Result<()> {
        let lock = if fs::symlink_metadata(&self.dir).is_ok_and(|m| m.file_type().is_symlink()) {
            ui::warn(format!(
                "{} is a symbolic link: the link is deleted, but the keys that it points to \
                 are not erased",
                self.dir.display()
            ));
            None
        } else {
            Some(self.destroy_keys()?)
        };
        let removed = fs::remove_dir_all(&self.dir)
            .with_context(|| format!("could not delete {}", self.dir.display()));
        drop(lock);
        removed
    }

    /// Renames this contact. Errors, with nothing renamed, if a contact named
    /// `new` already exists, or if another run is adding a key for this one.
    ///
    /// Runs find a contact's files by its name, so the contact's lock is
    /// taken first, which waits for any run using or changing its keys.
    /// Renamed under one, the contact would leave an `encrypt` nowhere to
    /// record the pad it used, and a `decrypt` would only find that out with
    /// its message already written.
    ///
    /// A run adding a key takes that lock last, to install the key, which
    /// can be hours later. It isn't waited for, and the contact isn't
    /// renamed under it (see [`Contact::refuse_while_adding_a_key`]).
    pub fn rename(self, new: &Name) -> Result<()> {
        let dest = Self::locate(new)?.dir;
        if dest.is_dir() {
            bail!("a contact named {new:?} already exists");
        }
        let lock = self.lock()?;
        self.refuse_while_adding_a_key(&self.key_files()?, "rename", "renamed")?;
        // Held across the rename, except on Windows, which won't rename a
        // directory while a file in it (here, the lock) is open. A run that
        // takes the lock in that gap has it open in turn, so the rename
        // fails and changes nothing.
        let held = (!cfg!(windows)).then_some(lock);
        let renamed = fs::rename(&self.dir, &dest)
            .with_context(|| format!("could not rename {}", self.dir.display()));
        drop(held);
        renamed
    }

    /// Lists all contacts, sorted by username.
    pub fn list_all() -> Result<Vec<Contact>> {
        let root = root()?;
        let mut names = list_valid_names(&root, |ft| ft.is_dir())?;
        names.sort();
        Ok(names
            .into_iter()
            .map(|name| Contact {
                dir: root.join(&name),
                name,
            })
            .collect())
    }

    pub fn card_path(&self) -> PathBuf {
        self.dir.join("card.toml")
    }

    pub fn keys_path(&self) -> PathBuf {
        self.dir.join("keys.toml")
    }

    fn kind_dir(&self, kind: KeyKind) -> PathBuf {
        self.dir.join(kind.dir_name())
    }

    pub fn key_path(&self, kind: KeyKind, key: &Name) -> PathBuf {
        self.kind_dir(kind).join(key)
    }

    pub fn has_key(&self, kind: KeyKind, key: &Name) -> bool {
        self.key_path(kind, key).is_file()
    }

    /// Lists key names of the given kind, sorted.
    pub fn list_keys(&self, kind: KeyKind) -> Result<Vec<Name>> {
        let mut names = list_valid_names(&self.kind_dir(kind), |ft| ft.is_file())?;
        names.sort();
        Ok(names)
    }

    pub fn existing_key(&self, kind: KeyKind, key: &Name) -> Result<PathBuf> {
        let path = self.key_path(kind, key);
        if path.is_file() {
            return Ok(path);
        }
        let other = kind.other();
        let hint = if self.has_key(other, key) {
            format!(" (there is a {other} key with that name)")
        } else {
            String::new()
        };
        bail!("{} has no {kind} key named {key:?}{hint}", self.name)
    }

    /// Returns the path for a new `kind` key named `key`. Errors if anything
    /// is already there, or if `keys.toml` can't be read.
    ///
    /// Called before making a key, so that these errors surface before the
    /// key is generated and tested, and again by [`LockedKeys::install`]:
    /// the name may have been taken in the meantime.
    pub fn new_key_path(&self, kind: KeyKind, key: &Name) -> Result<PathBuf> {
        self.load_keys()?;
        if self.has_key(kind, key) {
            bail!("{} already has a {kind} key named {key:?}", self.name);
        }
        let path = self.key_path(kind, key);
        ensure_absent(&path)?;
        Ok(path)
    }

    /// Destroys every key file of this contact (see [`destroy_key`]), and
    /// any temporary file left by an interrupted import or `generate` (see
    /// [`destroy_if_leftover`]). Returns the contact's lock, held from
    /// before the first file is destroyed (see [`Contact::delete`]).
    ///
    /// Errors, before anything is destroyed, if another run is still writing
    /// a temporary file (see [`Contact::refuse_while_adding_a_key`]).
    fn destroy_keys(&self) -> Result<File> {
        let lock = self.lock()?;
        let files = self.key_files()?;
        self.refuse_while_adding_a_key(&files, "delete", "deleted")?;
        // Leftovers first: one that can't be destroyed (it is hard-linked,
        // say) fails before any key is gone.
        let (leftovers, keys): (Vec<_>, Vec<_>) =
            files.iter().partition(|path| has_temp_name(path));
        for path in leftovers {
            // A file that a run has locked since the check above is skipped,
            // not waited for: that run destroys it on finding the contact
            // gone.
            destroy_if_leftover(path)
                .with_context(|| format!("could not erase {}", path.display()))?;
        }
        for path in keys {
            destroy_key(path)?;
        }
        Ok(lock)
    }

    /// Returns every non-directory entry of both key directories: the keys,
    /// and the temporary files of runs that are adding one or were
    /// interrupted (see `fsutil::TempFile`).
    fn key_files(&self) -> Result<Vec<PathBuf>> {
        let mut files = Vec::new();
        for kind in KeyKind::ALL {
            for entry in dir_entries(&self.kind_dir(kind))? {
                if !entry.file_type().is_ok_and(|t| t.is_dir()) {
                    files.push(entry.path());
                }
            }
        }
        Ok(files)
    }

    /// Errors if another run (an import or a `generate`) is still writing
    /// one of `files`, this contact's [`Contact::key_files`]. `verb` and
    /// `done` name the caller's operation in the error message ("rename",
    /// "renamed").
    ///
    /// A temporary file in use is locked, which tells it from a leftover
    /// (see `fsutil::TempFile`). That lock is only tried, never waited for:
    /// the caller holds this contact's lock, which the other run takes to
    /// install its key, so waiting would deadlock.
    fn refuse_while_adding_a_key(&self, files: &[PathBuf], verb: &str, done: &str) -> Result<()> {
        if let Some(busy) = files.iter().find(|path| is_temp_in_use(path)) {
            bail!(
                "a key is being generated or imported for {} ({} is in use), so nothing was \
                 {done}. Wait for that to finish, or stop it, and {verb} the contact again",
                self.name,
                busy.display()
            );
        }
        Ok(())
    }

    pub fn load_card(&self) -> Result<Card> {
        load_toml(&self.card_path())
    }

    pub fn save_card(&self, card: &Card) -> Result<()> {
        let text = toml::to_string_pretty(card).context("could not serialize card")?;
        write_atomic(&self.card_path(), text.as_bytes())
    }

    /// Reads `keys.toml` without locking. To change it, see
    /// [`Contact::lock_keys`].
    pub fn load_keys(&self) -> Result<KeysFile> {
        load_toml(&self.keys_path())
    }

    /// Private: outside this module, `keys.toml` is only saved through
    /// [`LockedKeys`].
    fn save_keys(&self, keys: &KeysFile) -> Result<()> {
        let text = toml::to_string_pretty(keys).context("could not serialize keys.toml")?;
        write_atomic(&self.keys_path(), text.as_bytes())
    }

    /// Locks this contact's key state, then reads `keys.toml`. The result is
    /// the only way to change the file, so every read-modify-write happens
    /// under the lock.
    pub fn lock_keys(&self) -> Result<LockedKeys<'_>> {
        let lock = self.lock()?;
        let keys = self.load_keys()?;
        Ok(LockedKeys {
            contact: self,
            keys,
            _lock: lock,
        })
    }

    /// Locks this contact's key state for hand-editing `keys.toml`, creating
    /// an empty file if there is none. Unlike [`Contact::lock_keys`], doesn't
    /// parse the file: a broken one has to be editable to be fixed.
    pub fn lock_for_editing(&self) -> Result<File> {
        let lock = self.lock()?;
        if !self.keys_path().exists() {
            self.save_keys(&KeysFile::default())?;
        }
        Ok(lock)
    }

    /// Takes an exclusive lock on this contact's key state (see
    /// [`fsutil::lock`]). Held across every read-modify-write of `keys.toml`,
    /// so that concurrent runs never hand out the same pad bytes twice.
    ///
    /// For changes to keys that don't read `keys.toml`. Otherwise use
    /// [`Contact::lock_keys`].
    fn lock(&self) -> Result<File> {
        let path = self.dir.join(".lock");
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .with_context(|| format!("could not open lock file {}", path.display()))?;
        fsutil::lock(&file).with_context(|| format!("could not lock {}", path.display()))?;
        Ok(file)
    }
}

/// A contact's `keys.toml`, read and held under the contact's lock (see
/// [`Contact::lock_keys`]) until dropped.
///
/// Every change to a key's record is a method here. Each goes with a change
/// to the key file, and the two are saved in an order that keeps a crash in
/// between from leaving a used key that looks unused.
pub struct LockedKeys<'a> {
    contact: &'a Contact,
    keys: KeysFile,
    _lock: File,
}

impl LockedKeys<'_> {
    pub fn contact(&self) -> &Contact {
        self.contact
    }

    /// Returns a key's recorded offset, in cells.
    pub fn get(&self, kind: KeyKind, key: &Name) -> Option<u32> {
        self.keys.get(kind, key)
    }

    /// Advances a key's recorded offset to `cell` and saves. A record never
    /// moves backwards.
    ///
    /// Follows the erasure of the pad that it accounts for. A run that is cut
    /// off in between leaves the record behind, which shows: the pad there
    /// is erased, and erased pad is refused.
    pub fn advance(&mut self, kind: KeyKind, key: &Name, cell: u32) -> Result<()> {
        if self.get(kind, key).is_none_or(|recorded| recorded < cell) {
            self.keys.set(kind, key, Some(cell));
            self.save()?;
        }
        Ok(())
    }

    /// Moves a new key into place and records its offset as 0. `new` holds
    /// the key, and must have been made for [`Contact::new_key_path`]:
    /// panics otherwise.
    ///
    /// The entry is written before the key appears: a crash in between
    /// leaves an entry without a key (harmless), never a key without an
    /// entry (see [`KeysFile`]).
    ///
    /// Errors, with nothing changed, if a key with this name exists. The
    /// caller's own [`Contact::new_key_path`] check predates the lock, and
    /// another key may have been added under the name and used since. The
    /// entry is then that key's usage, not a stale one to reset.
    pub fn install(&mut self, kind: KeyKind, key: &Name, new: TempFile) -> Result<()> {
        let dest = self.contact.new_key_path(kind, key)?;
        assert_eq!(new.dest(), dest, "the key was made for another place");

        // Also replaces a stale offset left by an earlier key of this name.
        if self.get(kind, key) != Some(0) {
            self.keys.set(kind, key, Some(0));
            self.save()?;
        }
        new.persist()
    }

    /// Renames a key and its record: records the offset under the new name,
    /// moves the key, then drops the old entry. The usage is thus on record
    /// under whichever name the key has, and an interruption leaves at worst
    /// an entry without a key.
    pub fn rename(&mut self, kind: KeyKind, old: &Name, new: &Name) -> Result<()> {
        let src = self.contact.existing_key(kind, old)?;
        let dest = self.contact.new_key_path(kind, new)?;
        let offset = self.get(kind, old);
        self.keys.set(kind, new, offset);
        self.save()?;
        fs::rename(&src, dest).with_context(|| format!("could not rename {}", src.display()))?;
        self.keys.set(kind, old, None);
        self.save()
    }

    /// Destroys a key (see [`destroy_key`]), then drops its record. An
    /// interruption leaves a partly destroyed key still on record, to be
    /// deleted again, never a sending key with forgotten usage.
    pub fn delete(&mut self, kind: KeyKind, key: &Name) -> Result<()> {
        destroy_key(&self.contact.existing_key(kind, key)?)?;
        self.keys.set(kind, key, None);
        self.save()
    }

    fn save(&self) -> Result<()> {
        self.contact.save_keys(&self.keys)
    }
}

/// Returns the entries of `dir`, or none if it doesn't exist.
fn dir_entries(dir: &Path) -> Result<Vec<fs::DirEntry>> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries.collect(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e),
    };
    entries.with_context(|| format!("could not read {}", dir.display()))
}

fn list_valid_names(dir: &Path, want: impl Fn(&fs::FileType) -> bool) -> Result<Vec<Name>> {
    let mut names = Vec::new();
    for entry in dir_entries(dir)? {
        // Follow symlinks so a symlinked key or contact directory still counts.
        let Ok(meta) = fs::metadata(entry.path()) else {
            continue;
        };
        if let Some(name) = entry.file_name().to_str()
            && let Ok(name) = name.parse()
            && want(&meta.file_type())
        {
            names.push(name);
        }
    }
    Ok(names)
}

fn load_toml<T: serde::de::DeserializeOwned + Default>(path: &Path) -> Result<T> {
    match fs::read_to_string(path) {
        Ok(text) => {
            toml::from_str(&text).with_context(|| format!("could not parse {}", path.display()))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(T::default()),
        Err(e) => Err(e).with_context(|| format!("could not read {}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(s: &str) -> Name {
        s.parse().unwrap()
    }

    #[test]
    fn keys_file_round_trips() {
        let (a, b, c) = (name("a"), name("b"), name("c"));
        let mut keys = KeysFile::default();
        keys.set(KeyKind::Send, &a, Some(1024));
        keys.set(KeyKind::Send, &b, Some(2048));
        keys.set(KeyKind::Send, &b, None);
        keys.set(KeyKind::Recv, &c, Some(0));
        let text = toml::to_string_pretty(&keys).unwrap();
        assert!(
            !text.contains("b ="),
            "a removed entry must be gone:\n{text}"
        );
        let parsed: KeysFile = toml::from_str(&text).unwrap();
        assert_eq!(parsed, keys);
        assert_eq!(parsed.get(KeyKind::Send, &a), Some(1024));
        assert_eq!(parsed.get(KeyKind::Send, &b), None);
        assert_eq!(parsed.get(KeyKind::Recv, &c), Some(0));
        assert_eq!(parsed.get(KeyKind::Recv, &a), None);

        let empty: KeysFile = toml::from_str("").unwrap();
        assert_eq!(empty, KeysFile::default());
    }

    #[test]
    fn keys_file_refuses_what_it_does_not_know() {
        for text in [
            "[sent]\nk1 = 1\n",
            "[send]\nk1 = 1\n\n[Recv]\nk2 = 0\n",
            "k1 = 1\n",
        ] {
            let err = toml::from_str::<KeysFile>(text).unwrap_err().to_string();
            assert!(err.contains("unknown field"), "{text:?}: {err}");
        }
        assert!(toml::from_str::<KeysFile>("[send]\nk1 = -1\n").is_err());
        assert!(toml::from_str::<KeysFile>("[send]\nk1 = \"0\"\n").is_err());
        assert!(toml::from_str::<KeysFile>("[send]\nk1 = 1.5\n").is_err());
        assert!(toml::from_str::<KeysFile>("[send]\nk1 = 1\n").is_ok());
        let last: KeysFile = toml::from_str("[recv]\nk1 = 4294967295\n").unwrap();
        assert_eq!(last.get(KeyKind::Recv, &name("k1")), Some(u32::MAX));
        let err = toml::from_str::<KeysFile>("[recv]\nk1 = 4294967296\n")
            .unwrap_err()
            .to_string();
        assert!(err.contains("u32"), "{err}");
        for text in [
            "[send]\nK1 = 1\n",
            "[recv]\n\"a.b\" = 1\n",
            "[send]\n\"\" = 0\n",
        ] {
            let err = toml::from_str::<KeysFile>(text).unwrap_err().to_string();
            assert!(
                err.contains("must be lowercase alphanumeric"),
                "{text:?}: {err}"
            );
        }
    }

    #[test]
    fn installing_never_resets_the_record_of_a_key_that_is_there() {
        use crate::testutil::temp_path;
        use std::io::Write;

        let root = temp_path("store-install");
        let contact = Contact {
            name: name("bob"),
            dir: root.join("bob"),
        };
        for kind in KeyKind::ALL {
            create_private_dir_all(&contact.kind_dir(kind)).unwrap();
        }
        let k1 = name("k1");
        let new_key = |kind: KeyKind, pad: &[u8]| {
            let mut new = TempFile::beside(&contact.key_path(kind, &k1)).unwrap();
            new.file().write_all(pad).unwrap();
            new
        };
        let recorded = |kind: KeyKind| contact.load_keys().unwrap().get(kind, &k1);
        let files = |kind: KeyKind| fs::read_dir(contact.kind_dir(kind)).unwrap().count();

        // An entry without a key is stale: installing resets it to 0.
        for kind in KeyKind::ALL {
            let mut keys = contact.lock_keys().unwrap();
            keys.advance(kind, &k1, 4).unwrap();
            keys.install(kind, &k1, new_key(kind, b"first")).unwrap();
            drop(keys);
            assert_eq!(recorded(kind), Some(0), "{kind} key");
        }

        // Resetting the entry of a key that is there would reuse its pad.
        for kind in KeyKind::ALL {
            let mut keys = contact.lock_keys().unwrap();
            keys.advance(kind, &k1, 2).unwrap();
            let err = keys
                .install(kind, &k1, new_key(kind, b"second"))
                .unwrap_err()
                .to_string();
            assert!(err.contains("already has a"), "{err}");
            drop(keys);

            assert_eq!(recorded(kind), Some(2), "{kind} key");
            assert_eq!(fs::read(contact.key_path(kind, &k1)).unwrap(), b"first");
            assert_eq!(files(kind), 1, "the refused key is cleaned up");
        }
    }

    #[test]
    fn card_round_trips_custom_fields() {
        let text = "Name = \"Alice\"\nPronouns = \"she/her\"\nSignal = \"alice.01\"\nAge = 30\n";
        let mut card: Card = toml::from_str(text).unwrap();
        assert_eq!(card.get("Name").as_deref(), Some("Alice"));
        assert_eq!(card.get("AKA"), None);
        assert_eq!(
            card.fields(),
            [
                ("Name", "Alice".to_string()),
                ("Pronouns", "she/her".to_string()),
                ("Age", "30".to_string()),
                ("Signal", "alice.01".to_string()),
            ]
        );
        let again: Card = toml::from_str(&toml::to_string_pretty(&card).unwrap()).unwrap();
        assert_eq!(again, card);

        let fields = Card::STANDARD_FIELDS.map(|field| (field, again.get(field)));
        assert_eq!(
            fields,
            [
                ("Name", Some("Alice".to_string())),
                ("AKA", None),
                ("Pronouns", Some("she/her".to_string())),
                ("Description", None),
            ]
        );

        card.set("AKA", "Al");
        card.set("Age", "31");
        assert_eq!(
            card.fields(),
            [
                ("Name", "Alice".to_string()),
                ("AKA", "Al".to_string()),
                ("Pronouns", "she/her".to_string()),
                ("Age", "31".to_string()),
                ("Signal", "alice.01".to_string()),
            ]
        );
        let again: Card = toml::from_str(&toml::to_string_pretty(&card).unwrap()).unwrap();
        assert_eq!(again, card);
    }
}
