//! End-to-end tests of the `paddy` binary. Each test gets its own data
//! directories (via `PADDY_DIR`), so nothing touches `~/paddy`.

mod contacts;
mod destruction;
mod full_scan;
#[cfg(unix)]
mod interrupt;
mod keys;
mod messages;
mod paper;
mod text;

use std::fs;
use std::io::Write;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const SEQ: &[&str] = &["--sequential"];

/// A user: their `PADDY_DIR` (`dir`) and working directory (`work`).
struct Person {
    dir: PathBuf,
    work: PathBuf,
}

struct Run {
    out: Output,
}

impl Run {
    #[track_caller]
    fn ok(self) -> Self {
        assert!(
            self.out.status.success(),
            "command failed:\n{}",
            String::from_utf8_lossy(&self.out.stderr)
        );
        self
    }

    #[track_caller]
    fn code(self, code: i32) -> Self {
        assert_eq!(
            self.out.status.code(),
            Some(code),
            "unexpected exit status:\n{}",
            String::from_utf8_lossy(&self.out.stderr)
        );
        self
    }

    /// Asserts exit status 1 and empty stdout. Returns stderr.
    #[track_caller]
    fn refused(self) -> String {
        let run = self.code(1);
        assert!(
            run.out.stdout.is_empty(),
            "a command that failed wrote to standard output:\n{}",
            run.stderr()
        );
        run.stderr()
    }

    /// Asserts that stderr has no warning.
    #[track_caller]
    fn quiet(self) -> Self {
        never_says(&self.stderr(), "warning:");
        self
    }

    fn stdout(&self) -> Vec<u8> {
        self.out.stdout.clone()
    }

    fn text(&self) -> String {
        String::from_utf8(self.out.stdout.clone()).unwrap()
    }

    fn stderr(&self) -> String {
        String::from_utf8_lossy(&self.out.stderr).into_owned()
    }
}

#[track_caller]
fn says(text: &str, part: &str) {
    assert!(text.contains(part), "{part:?} is not in:\n{text}");
}

#[track_caller]
fn never_says(text: &str, part: &str) {
    assert!(!text.contains(part), "{part:?} is in:\n{text}");
}

/// `len` bytes that aren't all alike: a pattern with a period of 251, which
/// lines up with no cell, line or batch.
fn sample(len: u32) -> Vec<u8> {
    (0..len).map(|i| (i * 31 % 251) as u8).collect()
}

fn scratch(test: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("cli-{test}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn files_in(dir: impl AsRef<Path>) -> usize {
    fs::read_dir(dir).unwrap().count()
}

#[cfg(unix)]
fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path
}

impl Person {
    fn new(root: &Path, name: &str) -> Person {
        let dir = root.join(name).join("paddy");
        let work = root.join(name).join("files");
        fs::create_dir_all(&work).unwrap();
        Person { dir, work }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.work.join(name)
    }

    /// `paddy` with `args`, as this person, with all three streams piped.
    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_paddy"));
        cmd.args(args)
            .current_dir(&self.work)
            .env("PADDY_DIR", &self.dir)
            .env_remove("VISUAL")
            .env_remove("EDITOR")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd
    }

    fn run_with(&self, args: &[&str], stdin: &[u8], env: &[(&str, &str)]) -> Run {
        let mut cmd = self.command(args);
        for (k, v) in env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().unwrap();
        // A run that fails before reading stdin (a usage error, say) may have
        // exited already: a broken pipe is not a test failure.
        match child.stdin.take().unwrap().write_all(stdin) {
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
            result => result.unwrap(),
        }
        Run {
            out: child.wait_with_output().unwrap(),
        }
    }

    fn run(&self, args: &[&str], stdin: &[u8]) -> Run {
        self.run_with(args, stdin, &[])
    }

    /// `paddy generate`, on Unix with `/dev/urandom` as `--entropy-file` so
    /// that the tests don't need a CPU with a hardware RNG. Give `--size`:
    /// the device never ends, so the default is a 256 MB key.
    fn generate(&self, args: &[&str]) -> Run {
        let mut all = vec!["generate"];
        all.extend_from_slice(args);
        if cfg!(unix) {
            all.extend_from_slice(&["--entropy-file", "/dev/urandom"]);
        }
        self.run(&all, b"")
    }

    fn import(&self, contact: &str, key: &str, path: &str, flags: &[&str]) -> Run {
        let import = ["keys", contact, "import", key, path];
        self.run(&[&import, flags].concat(), b"")
    }

    fn export(&self, contact: &str, key: &str, path: &str, flags: &[&str]) -> Run {
        let export = ["keys", contact, "export", key, path];
        self.run(&[&export, flags].concat(), b"")
    }

    /// Alice's side of the [`alice_and_bob`] key.
    fn encrypt(&self, flags: &[&str], message: &[u8]) -> Run {
        self.run(&[&["encrypt", "bob:k1"], flags].concat(), message)
    }

    fn send(&self, flags: &[&str], data: &[u8]) -> Vec<u8> {
        self.encrypt(flags, data).ok().stdout()
    }

    /// Bob's side of the [`alice_and_bob`] key.
    fn decrypt(&self, flags: &[&str], message: &[u8]) -> Run {
        self.run(&[&["decrypt", "alice:k1"], flags].concat(), message)
    }

    fn sending_key(&self) -> KeyFile {
        KeyFile::at(self.dir.join("bob/send/k1"))
    }

    fn receiving_key(&self) -> KeyFile {
        KeyFile::at(self.dir.join("alice/recv/k1"))
    }

    /// Number of files in `contact`'s key directories: keys, and any
    /// temporary file left beside them.
    fn stored(&self, contact: &str) -> usize {
        let contact = self.dir.join(contact);
        files_in(contact.join("send")) + files_in(contact.join("recv"))
    }

    fn keys_toml(&self, contact: &str) -> String {
        fs::read_to_string(self.dir.join(contact).join("keys.toml")).unwrap()
    }

    fn set_keys_toml(&self, contact: &str, keys: &str) {
        fs::write(self.dir.join(contact).join("keys.toml"), keys).unwrap();
    }

    /// The offset recorded for `key` in either table of `contact`'s
    /// `keys.toml`, in cells. Every other offset in these tests (`--offset`,
    /// and those in errors and warnings) is in bytes.
    fn offset(&self, contact: &str, key: &str) -> Option<u32> {
        let keys = self.keys_toml(contact);
        let mut entries = keys
            .lines()
            .filter_map(|line| line.strip_prefix(key)?.strip_prefix(" = "));
        let offset = entries.next()?.parse().unwrap();
        assert_eq!(entries.next(), None, "two entries for {key}:\n{keys}");
        Some(offset)
    }
}

/// A key file, with a snapshot of its contents taken by [`KeyFile::at`].
struct KeyFile {
    path: PathBuf,
    original: Vec<u8>,
}

fn bytes_of(cells: Range<usize>) -> Range<usize> {
    cells.start * 1024..cells.end * 1024
}

impl KeyFile {
    fn at(path: PathBuf) -> KeyFile {
        let original = fs::read(&path).unwrap();
        KeyFile { path, original }
    }

    fn read(&self) -> Vec<u8> {
        fs::read(&self.path).unwrap()
    }

    fn write(&self, key: &[u8]) {
        fs::write(&self.path, key).unwrap();
    }

    fn gone(&self, cells: Range<usize>) -> bool {
        self.read()[bytes_of(cells)].iter().all(|&b| b == 0)
    }

    fn whole(&self, cells: Range<usize>) -> bool {
        self.read()[bytes_of(cells.clone())] == self.original[bytes_of(cells)]
    }

    /// Whether the key is unchanged from `cell` to its end, which needn't be
    /// a cell boundary.
    fn whole_from(&self, cell: usize) -> bool {
        self.read()[cell * 1024..] == self.original[cell * 1024..]
    }

    fn intact(&self) -> bool {
        self.whole_from(0)
    }

    fn restore(&self, cells: Range<usize>) {
        let mut key = self.read();
        key[bytes_of(cells.clone())].copy_from_slice(&self.original[bytes_of(cells)]);
        self.write(&key);
    }

    fn restore_all(&self) {
        self.write(&self.original);
    }

    /// Zeroes the MAC bytes of `cells`, as an interrupted destruction may
    /// leave them: destroying a message's pad starts with those.
    fn zero_mac_keys(&self, cells: &[usize]) {
        let mut key = self.read();
        for cell in cells {
            key[cell * 1024..cell * 1024 + 32].fill(0);
        }
        self.write(&key);
    }

    fn zero(&self, bytes: Range<usize>) {
        let mut key = self.read();
        key[bytes].fill(0);
        self.write(&key);
    }
}

/// Alice and Bob, each with the other as a contact, sharing key `k1`
/// (Alice -> Bob) of `size`.
fn alice_and_bob(test: &str, size: &str) -> (Person, Person) {
    let root = scratch(test);
    let alice = Person::new(&root, "alice");
    let bob = Person::new(&root, "bob");
    alice.run(&["contacts", "add", "bob"], b"").ok();
    bob.run(&["contacts", "add", "alice"], b"").ok();
    let export = alice.file("k1.pad");
    let export = export.to_str().unwrap();
    alice
        .generate(&["bob:k1", export, "--size", size, "--skip-tests"])
        .ok();
    bob.import("alice", "k1", export, &["--skip-tests"]).ok();
    (alice, bob)
}

fn alone(test: &str) -> Person {
    Person::new(&scratch(test), "me")
}

fn me_with_bob(test: &str) -> Person {
    let me = alone(test);
    me.run(&["contacts", "add", "bob"], b"").ok();
    me
}
