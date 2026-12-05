//! Ctrl-C during `encrypt` and `decrypt`.
//!
//! Both commands reach a point after which stopping would leave something
//! half done. `encrypt` erases a message's pad before it writes the message,
//! so stopping in between costs the pad and the message. `decrypt` writes a
//! message's data before it erases the pad, so stopping in between leaves
//! data that is cut short, or pad that still decrypts a message whose data
//! is out. Up to that point Ctrl-C stops the command at once, with nothing
//! changed: an output file that the command had created for what it was
//! about to write is deleted again (see [`create`]). From that point on (see
//! [`hold`]) the command finishes first, however often Ctrl-C is pressed.
//!
//! Only Ctrl-C is handled. A command that is killed, or cut off by a crash or
//! a power failure, still leaves no pad that can be used twice (see
//! `paddy_core`), but what it was doing may be lost.

use anyhow::{Context, Result};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

/// The exit status of a command that Ctrl-C stopped: 128 + SIGINT, as a
/// shell reports a command that the signal killed.
const INTERRUPTED: i32 = 130;

struct State {
    /// Whether the command is past the point where it can be stopped
    /// harmlessly.
    holding: bool,
    /// The files that the command has created and not written to (see
    /// [`create`]).
    created: Vec<PathBuf>,
}

static STATE: Mutex<State> = Mutex::new(State {
    holding: false,
    created: Vec::new(),
});

fn state() -> MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(PoisonError::into_inner)
}

impl State {
    /// What Ctrl-C does. Returns whether the command is to stop: if so, the
    /// files that it created are deleted, so that it leaves nothing behind.
    fn stop(&mut self) -> bool {
        if self.holding {
            return false;
        }
        for path in self.created.drain(..) {
            let _ = std::fs::remove_file(path);
        }
        true
    }

    fn create<T>(&mut self, path: &Path, create: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        let file = create()?;
        self.created.push(path.to_path_buf());
        Ok(file)
    }

    fn discard(&mut self, path: &Path) {
        self.created.retain(|created| created != path);
        let _ = std::fs::remove_file(path);
    }
}

/// Takes over Ctrl-C for the rest of the process. Call once, before the
/// command does anything.
pub fn install() -> Result<()> {
    ctrlc::set_handler(on_ctrl_c).context("could not set up Ctrl-C handling")
}

/// Runs on a thread of its own each time Ctrl-C is pressed.
fn on_ctrl_c() {
    let mut state = state();
    if state.stop() {
        // Exits with the lock still held, so that the command can't get past
        // [`hold`] in the meantime and be cut off just after it, or create a
        // file that nothing would delete.
        std::process::exit(INTERRUPTED);
    }
    drop(state);
    eprintln!(
        "paddy: finishing this message, which can't be stopped halfway without losing it or \
         leaving its pad unerased"
    );
}

/// Marks the point of no return: from here to the end of the process, every
/// Ctrl-C is answered with a notice instead of stopping the command. Called
/// just before `encrypt` starts to erase a message's pad, which `paddy_core`
/// tells it of, and when the output of `decrypt` is first written to, which
/// `paddy_core` does once a message is authentic and before it erases the
/// pad. `decrypt` is also told by `paddy_core` just before the pad of an
/// authentic message is erased, and calls this then: a message that was
/// decrypted before has what is left of its pad erased with nothing written,
/// and stopping partway would leave the stored offset behind erased pad.
///
/// Harmless without [`install`], and when called again.
pub fn hold() {
    state().holding = true;
}

/// Creates the file at `path` with `create`, which must fail if anything is
/// there already. Until [`hold`], Ctrl-C deletes the file as it stops the
/// command: nothing has been written to it, and an exit from the handler
/// runs no destructor that would delete it.
///
/// Ctrl-C waits for `create`, so the file is never there without being known
/// here.
pub fn create<T>(path: &Path, create: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    state().create(path, create)
}

/// Deletes a file that [`create`] made, for a command that fails by itself
/// before it has written anything there.
pub fn discard(path: &Path) {
    state().discard(path);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::temp_path;
    use std::fs::{self, File};

    #[test]
    fn stopping_deletes_what_was_created_and_holding_keeps_it() {
        let dir = temp_path("interrupt-created");
        fs::create_dir_all(&dir).unwrap();
        let path = |name: &str| dir.join(name);
        let new = || State {
            holding: false,
            created: Vec::new(),
        };
        let create = |state: &mut State, name: &str| {
            let made = state.create(&path(name), || File::create_new(path(name)));
            made.map(drop)
        };

        // A file that the command didn't create is none of its business.
        fs::write(path("theirs"), b"kept").unwrap();
        let mut state = new();
        assert!(create(&mut state, "theirs").is_err());
        create(&mut state, "one").unwrap();
        create(&mut state, "two").unwrap();
        // One that the command gave up by itself is deleted then.
        state.discard(&path("one"));
        assert!(!path("one").exists() && path("two").exists());
        fs::write(path("one"), b"someone else's by now").unwrap();
        assert!(state.stop());
        assert!(!path("two").exists());
        assert!(path("one").exists() && path("theirs").exists());

        // Past the point of no return, Ctrl-C stops nothing and deletes
        // nothing.
        let mut state = new();
        create(&mut state, "written").unwrap();
        state.holding = true;
        assert!(!state.stop());
        assert!(path("written").exists());
    }
}
