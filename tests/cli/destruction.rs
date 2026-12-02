//! Pad destruction by `encrypt`, `decrypt` and key deletion: its order
//! against writing the output, and its completion after an interruption.

use super::{KeyFile, Run, SEQ, alice_and_bob, alone, never_says, says};
use std::fs;
use std::path::Path;

#[test]
fn sequential_messages_destroy_their_pad() {
    let (alice, bob) = alice_and_bob("destroy", "200kB");
    let alice_key = alice.sending_key();
    let bob_key = bob.receiving_key();
    assert_eq!(bob_key.read(), alice_key.read());

    // 1000 bytes make a message of 1020, padded to 1024: two cells. Then one
    // more cell.
    let first = alice.send(SEQ, &[7; 1000]);
    let second = alice.send(SEQ, b"second");
    assert!(alice_key.gone(0..3) && alice_key.whole_from(3));
    assert!(bob_key.intact());

    let out = bob.decrypt(SEQ, &first).ok().stdout();
    assert_eq!(out, vec![7; 1000]);
    assert!(bob_key.gone(0..2) && bob_key.whole_from(2));

    let err = bob.decrypt(&["--offset", "0"], &first).refused();
    says(&err, "erased");
    // Destroyed pad is an all-zero MAC key, which gives any message an
    // all-zero tag: such a forgery must be refused, not verified.
    let mut forged = vec![0u8; 16];
    forged.extend_from_slice(&[0; 16]);
    let err = bob.decrypt(&["--offset", "0"], &forged).refused();
    says(&err, "erased");
    let mut forged_unordered = 1u32.to_le_bytes().to_vec();
    forged_unordered.extend_from_slice(&forged);
    let err = bob.decrypt(&[], &forged_unordered).code(1).stderr();
    says(&err, "erased");
    // Without its MAC key, the message can't be told from the forgeries: the
    // error only says that it was decrypted before if it is authentic.
    for (flags, message) in [
        (&["--offset", "0"][..], &first),
        (&["--offset", "0"], &forged),
        (&[], &forged_unordered),
    ] {
        let err = bob.decrypt(flags, message).code(1).stderr();
        assert!(
            err.contains("can't be authenticated or decrypted. If it is authentic, it")
                && err.contains("was decrypted before"),
            "{flags:?}: {err}"
        );
    }

    assert_eq!(bob.decrypt(SEQ, &second).ok().stdout(), b"second");
    assert_eq!(bob.offset("alice", "k1"), Some(3));

    for offset in ["0", "1024", "2048"] {
        let err = alice.encrypt(&["--offset", offset], b"x").refused();
        says(&err, "erased");
    }
    // A two-cell message that starts in intact pad (cell 3) and runs into
    // destroyed pad (cell 4).
    alice.set_keys_toml("bob", "[send]\nk1 = 4\n");
    alice.encrypt(SEQ, b"uses the cell at 4096").ok();
    assert!(alice_key.whole(3..4) && alice_key.gone(4..5));
    let err = alice
        .encrypt(&["--offset", "3072"], &[1; 1000])
        .code(1)
        .stderr();
    says(&err, "the pad at offset 4096 is erased (all zeros)");
    assert!(alice_key.whole(3..4));
    assert_eq!(alice.offset("bob", "k1"), Some(5));
}

#[test]
fn unordered_messages_destroy_their_pad() {
    let (alice, bob) = alice_and_bob("unordered-destroy", "200kB");
    let alice_key = alice.sending_key();
    let bob_key = bob.receiving_key();

    let enc = alice.send(&[], b"first");
    assert!(alice_key.gone(0..1) && alice_key.whole_from(1));
    let armored = alice.send(&["--armor"], b"second");
    assert!(alice_key.gone(0..2) && alice_key.whole_from(2));
    assert!(bob_key.intact());

    // `decrypt` detects the armored message without a flag.
    for (cells, (message, data)) in [(&enc, &b"first"[..]), (&armored, b"second")]
        .into_iter()
        .enumerate()
    {
        assert_eq!(bob.decrypt(&[], message).ok().stdout(), data);
        assert!(bob_key.gone(0..cells + 1) && bob_key.whole_from(cells + 1));
        let err = bob.decrypt(&[], message).refused();
        says(&err, "erased");
    }
}

/// A run reads a message's pad and only then destroys it: unless runs take
/// turns, two could each find the pad whole and encrypt with it. (A key file
/// has no contact, whose lock would keep them apart.)
#[test]
fn runs_that_use_the_same_key_file_take_turns() {
    let me = &alone("turns");
    for round in 0..12 {
        let mut pad = vec![0u8; 4096];
        getrandom::fill(&mut pad).unwrap();
        fs::write(me.file("pad.key"), &pad).unwrap();
        let key = KeyFile::at(me.file("pad.key"));

        let runs: Vec<Run> = std::thread::scope(|scope| {
            let runs: Vec<_> = (0..6u8)
                .map(|i| {
                    let message = [b'a' + i; 100];
                    scope.spawn(move || me.run(&["encrypt", "pad.key", "--offset", "0"], &message))
                })
                .collect();
            runs.into_iter().map(|run| run.join().unwrap()).collect()
        });

        let (sent, refused): (Vec<&Run>, Vec<&Run>) =
            runs.iter().partition(|run| run.out.status.success());
        assert_eq!(
            sent.len(),
            1,
            "round {round}: one pad encrypted {} messages",
            sent.len()
        );
        for run in refused {
            assert!(run.stdout().is_empty());
            says(&run.stderr(), "is erased (all zeros)");
        }
        assert!(key.gone(0..1) && key.whole_from(1));
    }
}

#[test]
fn output_that_cannot_be_written_costs_nothing() {
    let (alice, bob) = alice_and_bob("output", "200kB");
    let alice_key = alice.sending_key();
    let bob_key = bob.receiving_key();
    let bad = "no-such-directory/out";

    let err = alice
        .encrypt(&["--sequential", "-o", bad], b"one")
        .code(1)
        .stderr();
    says(&err, "could not write");
    assert_eq!(alice.offset("bob", "k1"), Some(0));
    assert!(alice_key.intact());
    let one = alice.send(SEQ, b"one");
    let two = alice.send(SEQ, b"two");

    let state = bob.keys_toml("alice");
    let err = bob
        .decrypt(&["--sequential", "-o", bad], &one)
        .code(1)
        .stderr();
    says(&err, "could not write");
    assert_eq!(bob.keys_toml("alice"), state);
    assert!(bob_key.intact());
    bob.decrypt(&["--sequential", "-o", "one"], &one).ok();
    assert_eq!(fs::read(bob.file("one")).unwrap(), b"one");
    assert_eq!(bob.decrypt(SEQ, &two).ok().stdout(), b"two");

    // A read-only key, whose pad can't be destroyed, is refused when it is
    // opened: before anything is output or recorded.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let three = alice.send(SEQ, b"three");
        fs::set_permissions(&bob_key.path, fs::Permissions::from_mode(0o400)).unwrap();
        fs::set_permissions(&alice_key.path, fs::Permissions::from_mode(0o400)).unwrap();
        // Permissions don't stop root.
        if fs::OpenOptions::new()
            .write(true)
            .open(&bob_key.path)
            .is_err()
        {
            let state = bob.keys_toml("alice");
            let err = bob.decrypt(SEQ, &three).refused();
            says(&err, "to erase the pad");
            assert_eq!(bob.keys_toml("alice"), state);

            let err = alice.encrypt(SEQ, b"four").refused();
            says(&err, "to erase the pad");
            assert_eq!(alice.offset("bob", "k1"), Some(3));

            fs::write(alice.file("kept.enc"), b"an earlier message").unwrap();
            for out in ["kept.enc", "new.enc"] {
                let err = alice
                    .encrypt(&["--sequential", "-o", out], b"four")
                    .code(1)
                    .stderr();
                says(&err, "to erase the pad");
            }
            assert_eq!(
                fs::read(alice.file("kept.enc")).unwrap(),
                b"an earlier message"
            );
            assert!(!alice.file("new.enc").exists());
        }
        fs::set_permissions(&bob_key.path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(bob.decrypt(SEQ, &three).ok().stdout(), b"three");

        // A failure after the output file has been opened: in a read-only
        // contact directory, the new offset can't be recorded.
        fs::set_permissions(&alice_key.path, fs::Permissions::from_mode(0o600)).unwrap();
        let contact = alice.dir.join("bob");
        fs::set_permissions(&contact, fs::Permissions::from_mode(0o500)).unwrap();
        // Permissions don't stop root.
        if fs::File::create(contact.join("probe")).is_err() {
            fs::write(alice.file("kept.enc"), b"an earlier message").unwrap();
            let err = alice
                .encrypt(&["--sequential", "-o", "kept.enc"], b"four")
                .code(1)
                .stderr();
            says(&err, "keys.toml");
            assert_eq!(
                fs::read(alice.file("kept.enc")).unwrap(),
                b"an earlier message"
            );
            assert_eq!(alice.offset("bob", "k1"), Some(3));
            assert!(alice_key.whole_from(3));
        }
        fs::set_permissions(&contact, fs::Permissions::from_mode(0o700)).unwrap();
        let _ = fs::remove_file(contact.join("probe"));
    }
}

#[test]
fn the_output_is_never_the_key() {
    let (alice, bob) = alice_and_bob("output-is-key", "200kB");
    let alice_key = alice.sending_key();
    let bob_key = bob.receiving_key();
    let refused = |run: Run| says(&run.refused(), "is the key file itself");

    let stored = alice_key.path.to_str().unwrap();
    refused(alice.encrypt(&["-o", stored], b"one"));
    let by_path = |key: &str| alice.run(&["encrypt", key, "--offset", "0", "-o", stored], b"one");
    refused(by_path(stored));
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&alice_key.path, alice.file("soft")).unwrap();
        fs::hard_link(&alice_key.path, alice.file("hard")).unwrap();
        for name in ["soft", "hard"] {
            refused(alice.encrypt(&["-o", name], b"one"));
            refused(by_path(name));
        }
    }
    assert_eq!(alice.offset("bob", "k1"), Some(0));
    assert!(alice_key.intact());

    let one = alice.send(SEQ, b"one");
    let onto_key = ["--sequential", "-o", bob_key.path.to_str().unwrap()];
    let state = bob.keys_toml("alice");
    refused(bob.decrypt(&onto_key, &one));
    assert_eq!(bob.keys_toml("alice"), state);
    assert!(bob_key.intact());
    bob.decrypt(&["--sequential", "-o", "one"], &one).ok();
    assert_eq!(fs::read(bob.file("one")).unwrap(), b"one");
    assert_eq!(bob.offset("alice", "k1"), Some(1));

    // As if destroying the pad had been interrupted before any of it was
    // gone: the message decrypts again, and still not over the key.
    bob_key.restore_all();
    let again = ["--offset", "0", "-o", bob_key.path.to_str().unwrap()];
    refused(bob.decrypt(&again, &one));
    assert!(bob_key.intact());
    assert_eq!(bob.decrypt(&["--offset", "0"], &one).ok().stdout(), b"one");
}

#[cfg(unix)]
#[test]
fn decrypted_output_is_private() {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    let (alice, bob) = alice_and_bob("private", "200kB");
    let mode = |path: PathBuf| fs::metadata(path).unwrap().permissions().mode() & 0o777;

    alice.encrypt(&["-o", "one.enc"], b"one").ok();
    let enc = fs::read(alice.file("one.enc")).unwrap();
    bob.decrypt(&["-o", "one.txt"], &enc).ok();
    assert_eq!(fs::read(bob.file("one.txt")).unwrap(), b"one");
    assert_eq!(mode(bob.file("one.txt")), 0o600);
    let mut forged = alice.send(&[], b"two");
    forged[20] ^= 1;
    bob.decrypt(&["-o", "two.txt"], &forged).code(1);
    assert!(!bob.file("two.txt").exists());

    fs::write(bob.file("shared.txt"), b"old").unwrap();
    fs::set_permissions(bob.file("shared.txt"), fs::Permissions::from_mode(0o644)).unwrap();
    let enc = alice.send(&[], b"three");
    bob.decrypt(&["-o", "shared.txt"], &enc).ok();
    assert_eq!(fs::read(bob.file("shared.txt")).unwrap(), b"three");
    assert_eq!(mode(bob.file("shared.txt")), 0o644);
}

/// Output to a file is synced before its pad is destroyed. A pipe or a
/// device can't be synced, and is written without that.
#[cfg(unix)]
#[test]
fn decrypted_output_can_be_a_pipe_or_a_device() {
    let (alice, bob) = alice_and_bob("unstored", "200kB");

    // The standard output of these runs is a pipe.
    let enc = alice.send(&[], b"one");
    let run = bob.decrypt(&["-o", "/dev/stdout"], &enc).ok();
    assert_eq!(run.stdout(), b"one");
    assert_eq!(bob.offset("alice", "k1"), Some(1));
    let err = bob.decrypt(&["-o", "/dev/stdout"], &enc).refused();
    says(&err, "is erased (all zeros)");

    let enc = alice.send(&[], b"two");
    bob.decrypt(&["-o", "/dev/null"], &enc).ok();
    assert_eq!(bob.offset("alice", "k1"), Some(2));
    bob.decrypt(&["-o", "/dev/null"], &enc).code(1);
}

/// Decrypting a message again finishes an interrupted destruction of its
/// pad. It only decrypts again if none of that pad had gone.
///
/// A sequential message needs `--offset` for that: the stored offset has
/// moved past it, and a message is only tried in one place.
#[test]
fn an_interrupted_destruction_is_finished() {
    let (alice, bob) = alice_and_bob("interrupted", "200kB");
    let bob_key = bob.receiving_key();
    // Three cells each: 2000 bytes make a message that is padded to 2048.
    let send = |flags: &[&str]| alice.send(flags, &[9; 2000]);
    let refused = |run: Run, finished: bool| {
        let err = run.refused();
        assert_eq!(
            err.contains("was interrupted while erasing"),
            finished,
            "{err}"
        );
        err
    };

    // 1. Interrupted while zeroing the MAC bytes of the later cells. The
    // message's MAC key survives, so it can't be decrypted but still
    // authenticates, which is what lets the rest of its pad be destroyed.
    let first = send(&[]);
    bob_key.zero_mac_keys(&[2]);
    // A forgery fails against the surviving MAC key: the key file is left
    // as it is, and the error doesn't say "decrypted before".
    let mut forged = first.clone();
    forged[30] ^= 1;
    let before = bob_key.read();
    let err = refused(bob.decrypt(&[], &forged), false);
    says(&err, "message failed authentication");
    never_says(&err, "decrypted before");
    assert_eq!(bob_key.read(), before);
    let err = refused(bob.decrypt(&[], &first), true);
    says(&err, "erased");
    assert!(bob_key.gone(0..3) && bob_key.whole(3..4));
    refused(bob.decrypt(&[], &first), false);

    // 2. Interrupted partway through the rest, with all MAC bytes zeroed.
    let second = send(&[]);
    bob_key.zero_mac_keys(&[3, 4, 5]);
    bob_key.zero(3 * 1024..4 * 1024 + 300);
    refused(bob.decrypt(&[], &second), true);
    assert!(bob_key.gone(3..6) && bob_key.whole(6..7));

    // 3. A sequential message. Its pad is destroyed after the stored offset
    // has moved past it, so without `--offset` it is only tried there, where
    // it isn't authentic, and nothing is done to the pad that it used.
    bob.set_keys_toml("alice", "[recv]\nk1 = 6\n");
    let third = send(SEQ);
    assert_eq!(bob.decrypt(SEQ, &third).ok().stdout(), vec![9; 2000]);
    assert_eq!(bob.offset("alice", "k1"), Some(9));
    let tried_in_one_place = |message: &[u8]| {
        let before = bob_key.read();
        let err = refused(bob.decrypt(SEQ, message), false);
        says(&err, "failed authentication");
        says(
            &err,
            "tried at offset 9216, where the next sequential message",
        );
        never_says(&err, "is authentic at");
        never_says(&err, "warning:");
        assert_eq!(bob_key.read(), before);
        assert_eq!(bob.offset("alice", "k1"), Some(9));
    };
    // As if that run had been interrupted as in 1.
    bob_key.restore(6..9);
    bob_key.zero_mac_keys(&[7, 8]);
    tried_in_one_place(&third);
    let err = refused(bob.decrypt(&["--offset", "6144"], &third), true);
    says(
        &err,
        "this message is authentic at offset 6144, but the pad at offset 7168",
    );
    says(&err, "decrypted before");
    assert!(bob_key.gone(6..9) && bob_key.whole(9..10));

    // 4. Interrupted once the offset was recorded, before any pad was zeroed.
    // Neither the message nor a forgery of it is tried at its intact pad
    // unasked: that would give a forgery a second MAC key to be tried with.
    bob_key.restore(6..9);
    let mut forged = third.clone();
    forged[30] ^= 1;
    for message in [&forged, &third] {
        tried_in_one_place(message);
        assert!(bob_key.whole(6..9));
    }
    let run = bob.decrypt(&["--offset", "6144", "-o", "no-such-directory/out"], &third);
    let err = refused(run, false);
    says(&err, "could not write");
    let err = refused(bob.decrypt(&["--offset", "6144"], &forged), false);
    says(&err, "failed authentication");
    assert!(bob_key.whole(6..9));
    let run = bob.decrypt(&["--offset", "6144"], &third).ok();
    assert_eq!(run.stdout(), vec![9; 2000]);
    assert!(bob_key.gone(6..9) && bob_key.whole(9..10));
    assert_eq!(bob.offset("alice", "k1"), Some(9));
    let err = refused(bob.decrypt(&["--offset", "6144"], &third), false);
    says(&err, "erased");
    tried_in_one_place(&third);

    let fourth = send(SEQ);
    assert_eq!(bob.decrypt(SEQ, &fourth).ok().stdout(), vec![9; 2000]);
    assert!(bob_key.gone(0..12) && bob_key.whole(12..13));
}

#[test]
fn deleting_a_key_destroys_it() {
    let (alice, bob) = alice_and_bob("delete", "100kB");
    // A hard link keeps a key's contents observable after deletion.
    let watch = |key: &Path, name: &str| {
        let other = alice.work.with_file_name(name);
        fs::hard_link(key, &other).unwrap();
        other
    };
    let zeroed = |watched: &Path| {
        let bytes = fs::read(watched).unwrap();
        assert_eq!(bytes.len(), 100_000);
        assert!(bytes.iter().all(|&b| b == 0), "{}", watched.display());
    };

    let alice_key = alice.sending_key().path;
    let watched = watch(&alice_key, "alice-k1");
    alice.encrypt(&[], b"x").ok();
    alice.run(&["keys", "bob", "delete", "k1"], b"n\n").code(1);
    assert!(fs::read(&watched).unwrap()[1024..].iter().any(|&b| b != 0));
    alice
        .run(&["keys", "bob", "delete", "k1", "--yes"], b"")
        .ok();
    assert!(!alice_key.exists());
    assert_eq!(alice.offset("bob", "k1"), None);
    zeroed(&watched);

    // Deleting a contact destroys its keys of both kinds, and the temporary
    // file of an interrupted import (`partial`).
    bob.generate(&["alice:out", "--size", "100kB", "--skip-tests"])
        .ok();
    let received = watch(&bob.receiving_key().path, "bob-k1");
    let sending = watch(&bob.dir.join("alice/send/out"), "bob-out");
    let partial = bob.dir.join("alice/recv/.k2.paddy-4242-0");
    fs::write(&partial, fs::read(&sending).unwrap()).unwrap();
    // A leftover that has another name isn't overwritten: it could be a link
    // to any file at all. The deletion fails before any key is destroyed.
    let left_over = watch(&partial, "bob-partial");
    let delete = || bob.run(&["contacts", "delete", "alice", "--yes"], b"");
    says(
        &delete().code(1).stderr(),
        "it has another name (a hard link)",
    );
    assert!(fs::read(&left_over).unwrap().iter().any(|&b| b != 0));
    assert_eq!(bob.stored("alice"), 3, "no key is destroyed before it");
    // An open file keeps its contents observable after deletion too.
    fs::remove_file(&left_over).unwrap();
    let mut left_over = fs::File::open(&partial).unwrap();
    delete().ok();
    assert!(!bob.dir.join("alice").exists());
    for watched in [&received, &sending] {
        zeroed(watched);
    }
    let mut left = Vec::new();
    std::io::Read::read_to_end(&mut left_over, &mut left).unwrap();
    assert_eq!(left, vec![0u8; 100_000]);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        alice
            .generate(&["elsewhere.pad", "--size", "10kB", "--skip-tests"])
            .ok();
        let elsewhere = alice.file("elsewhere.pad");
        let original = fs::read(&elsewhere).unwrap();
        let link = alice.dir.join("bob/send/linked");
        std::os::unix::fs::symlink(&elsewhere, &link).unwrap();
        let err = alice
            .run(&["keys", "bob", "delete", "linked", "--yes"], b"")
            .ok()
            .stderr();
        says(&err, "symbolic link");
        assert!(fs::symlink_metadata(&link).is_err());
        assert_eq!(fs::read(&elsewhere).unwrap(), original);

        alice
            .generate(&["bob:locked", "--size", "10kB", "--skip-tests"])
            .ok();
        let locked = alice.dir.join("bob/send/locked");
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o400)).unwrap();
        // Permissions don't stop root.
        if fs::OpenOptions::new().write(true).open(&locked).is_err() {
            let err = alice
                .run(&["keys", "bob", "delete", "locked", "--yes"], b"")
                .code(1)
                .stderr();
            says(&err, "to erase it");
            assert!(locked.exists());
            assert_eq!(alice.offset("bob", "locked"), Some(0));
        }
    }
}
