//! Ctrl-C during `encrypt` and `decrypt`: a real SIGINT, sent to the binary.

use super::{Person, alice_and_bob, sample, says};
use std::io::{Read, Write};
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, Command, ExitStatus};
use std::time::{Duration, Instant};

/// The exit status of a command that Ctrl-C stopped.
const INTERRUPTED: i32 = 130;

/// More data than a pipe holds. A command that writes this much to a pipe
/// that nobody reads stays where it is: in the middle of its output, past
/// the point where it can be stopped harmlessly.
const LONG: u32 = 1_000_000;

/// Starts `paddy` with `args`, and gives it `input` on its standard input.
fn start(person: &Person, args: &[&str], input: &[u8]) -> Child {
    let mut child = person.command(args).spawn().unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child
}

/// What Ctrl-C sends to a command in the foreground.
fn interrupt(child: &Child) {
    let sent = Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(sent.success(), "the command has already exited");
}

/// Gives a command time to act on a signal, or to get to where it waits.
fn settle() {
    std::thread::sleep(Duration::from_millis(500));
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(started.elapsed() < Duration::from_secs(60), "{what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Waits for `child` to exit, which it has to do by itself.
fn exit_of(child: &mut Child) -> ExitStatus {
    let mut status = None;
    wait_until("the command didn't exit", || {
        status = child.try_wait().unwrap();
        status.is_some()
    });
    status.unwrap()
}

#[track_caller]
fn still_running(child: &mut Child) {
    let exited = child.try_wait().unwrap();
    assert!(exited.is_none(), "the command stopped: {exited:?}");
}

fn rest_of(stream: &mut impl Read) -> Vec<u8> {
    let mut rest = Vec::new();
    stream.read_to_end(&mut rest).unwrap();
    rest
}

fn notice_of(child: &mut Child) -> String {
    String::from_utf8(rest_of(child.stderr.as_mut().unwrap())).unwrap()
}

#[test]
fn ctrl_c_stops_a_command_that_has_changed_nothing() {
    let (alice, bob) = alice_and_bob("interrupt-idle", "200kB");
    let message = alice.send(&[], b"waiting");
    // Each waits for input that never ends: its standard input stays open.
    for (person, args, key) in [
        (&alice, ["encrypt", "bob:k1"], alice.sending_key()),
        (&bob, ["decrypt", "alice:k1"], bob.receiving_key()),
    ] {
        let contact = if args[0] == "encrypt" { "bob" } else { "alice" };
        let state = person.keys_toml(contact);
        let mut child = person.command(&args).spawn().unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(&message[..10]).unwrap();
        settle();
        still_running(&mut child);
        interrupt(&child);
        let status = exit_of(&mut child);
        // Stopped by the handler. (If the signal got there before the
        // handler was in place, it stopped the command as it does any other.)
        assert!(
            status.code() == Some(INTERRUPTED) || status.signal() == Some(2),
            "{args:?}: {status:?}"
        );
        assert!(rest_of(child.stdout.as_mut().unwrap()).is_empty());
        assert_eq!(notice_of(&mut child), "");
        assert!(key.intact(), "{args:?}");
        assert_eq!(person.keys_toml(contact), state);
        drop(stdin);
    }
    assert_eq!(bob.decrypt(&[], &message).ok().stdout(), b"waiting");
}

/// Starts encrypting `data` to a pipe, and returns once the pad that
/// the message uses is being erased.
fn encrypting(alice: &Person, data: &[u8]) -> Child {
    let key = alice.sending_key();
    let child = start(alice, &["encrypt", "bob:k1"], data);
    wait_until("no pad was erased", || key.gone(0..1));
    child
}

#[test]
fn ctrl_c_waits_for_a_message_whose_pad_is_being_erased() {
    let (alice, bob) = alice_and_bob("interrupt-encrypt", "2MB");
    let key = alice.sending_key();
    let data = sample(LONG);
    let mut child = encrypting(&alice, &data);

    // Stopping here would cost the pad and the message, however often it is
    // asked for.
    for _ in 0..2 {
        interrupt(&child);
        settle();
        still_running(&mut child);
    }

    // Once its output is read, the command finishes as if nothing had
    // happened, but for a notice each time.
    let message = rest_of(child.stdout.as_mut().unwrap());
    assert!(exit_of(&mut child).success());
    let notice = "paddy: finishing this message, which can't be stopped halfway without losing \
                  it or leaving its pad unerased\n";
    assert_eq!(notice_of(&mut child), notice.repeat(2));
    let used = alice.offset("bob", "k1").unwrap() as usize;
    assert!(used > 900 && key.gone(0..used) && key.whole_from(used));
    assert_eq!(bob.decrypt(&[], &message).ok().stdout(), data);
}

#[test]
fn ctrl_c_waits_for_data_that_is_being_written() {
    let (alice, bob) = alice_and_bob("interrupt-decrypt", "2MB");
    let key = bob.receiving_key();
    let data = sample(LONG);
    let message = alice.send(&[], &data);

    let mut child = start(&bob, &["decrypt", "alice:k1"], &message);
    let mut stdout = child.stdout.take().unwrap();
    // The first of the data shows that the command is writing it, which it
    // does before it erases the pad. The rest doesn't fit in the pipe.
    let mut out = vec![0u8; 1000];
    stdout.read_exact(&mut out).unwrap();
    assert!(key.intact());

    interrupt(&child);
    settle();
    still_running(&mut child);

    out.extend(rest_of(&mut stdout));
    assert!(exit_of(&mut child).success());
    assert!(out == data, "the data came out wrong");
    says(&notice_of(&mut child), "paddy: finishing this message");
    let used = bob.offset("alice", "k1").unwrap() as usize;
    assert!(used > 900 && key.gone(0..used) && key.whole_from(used));
}
