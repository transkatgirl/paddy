//! `decrypt --full-scan`.

use super::{KeyFile, SEQ, alice_and_bob, alone, never_says, says};
use std::fs;
use std::ops::Range;

const SCAN: &[&str] = &["--sequential", "--full-scan"];

#[test]
fn full_scan_finds_a_sequential_message_that_is_out_of_step() {
    let (alice, bob) = alice_and_bob("scan-sequential", "200kB");
    let bob_key = bob.receiving_key();

    let a = alice.send(SEQ, b"a");
    let run = bob.decrypt(SCAN, &a).ok().quiet();
    assert_eq!(run.stdout(), b"a");
    assert_eq!(bob.offset("alice", "k1"), Some(1));

    // `late` is held back, so `c` (two cells) isn't where the next message
    // is expected.
    let late = alice.send(SEQ, b"late");
    let c = alice.send(SEQ, &[3; 1000]);
    let d = alice.send(SEQ, b"d");
    let hint = "use --full-scan to try it at every other offset";
    let err = bob.decrypt(SEQ, &c).refused();
    says(&err, "give this message's --offset, ");
    says(&err, hint);
    assert_eq!(bob.offset("alice", "k1"), Some(1));
    assert!(bob_key.gone(0..1) && bob_key.whole(1..195));

    let run = bob.decrypt(SCAN, &c).ok();
    assert_eq!(run.stdout(), vec![3; 1000]);
    let err = run.stderr();
    says(
        &err,
        "warning: this message can't be decrypted at offset 1024: message failed \
         authentication: it was modified or truncated, or doesn't match this key and \
         offset. It was tried at offset 1024, where the next sequential message is expected",
    );
    says(
        &err,
        "an unordered message from the sender. --full-scan now tries it at every other",
    );
    says(
        &err,
        "warning: this message is authentic at offset 2048, not at offset 1024",
    );
    // Nothing is said about `late`, which hasn't arrived.
    assert_eq!(err.matches("warning:").count(), 2, "{err}");
    never_says(&err, "error:");
    assert_eq!(bob.offset("alice", "k1"), Some(4));
    assert!(
        bob_key.gone(0..1) && bob_key.whole(1..2) && bob_key.gone(2..4) && bob_key.whole(4..195)
    );
    let run = bob.decrypt(SEQ, &d).ok().quiet();
    assert_eq!(run.stdout(), b"d");
    assert_eq!(bob.offset("alice", "k1"), Some(5));

    // Found behind the stored offset, which never moves back.
    let run = bob.decrypt(SCAN, &late).ok();
    assert_eq!(run.stdout(), b"late");
    let err = run.stderr();
    says(&err, "can't be decrypted at offset 5120");
    says(&err, "authentic at offset 1024, not at offset 5120");
    assert_eq!(bob.offset("alice", "k1"), Some(5));
    assert!(bob_key.gone(0..5) && bob_key.whole(5..195));

    // A replay, whose pad is gone, and a forgery are found nowhere. Each is
    // tried at 189 cells: the key's 195, less the 5 that are destroyed and
    // the one where it was tried first.
    let e = alice.send(SEQ, b"e");
    let mut forged = e.clone();
    forged[6] ^= 1;
    let state = bob.keys_toml("alice");
    for message in [&late, &forged] {
        let err = bob.decrypt(SCAN, message).refused();
        says(
            &err,
            "warning: this message can't be decrypted at offset 5120",
        );
        assert!(
            err.contains(
                "error: --full-scan did not find this message: it is not authentic at any \
                 of the 189 other offsets"
            ) && err.matches("message failed authentication").count() == 1,
            "{err}"
        );
        never_says(&err, hint);
        assert_eq!(bob.keys_toml("alice"), state);
        assert!(bob_key.gone(0..5) && bob_key.whole(5..195));
    }
    let run = bob.decrypt(SCAN, &e).ok().quiet();
    assert_eq!(run.stdout(), b"e");

    // Without `keys.toml` the stored offset is 0 again, where the pad is
    // destroyed.
    fs::remove_file(bob.dir.join("alice/keys.toml")).unwrap();
    let f = alice.send(SEQ, b"f");
    let err = bob.decrypt(SEQ, &f).refused();
    says(&err, "lost its place");
    says(&err, hint);
    let run = bob.decrypt(SCAN, &f).ok();
    assert_eq!(run.stdout(), b"f");
    let err = run.stderr();
    says(
        &err,
        "can't be decrypted at offset 0: the pad at offset 0 is erased (all zeros), and that \
         is where the next sequential message is expected",
    );
    says(&err, "authentic at offset 6144, not at offset 0");
    never_says(&err, hint);
    assert_eq!(bob.offset("alice", "k1"), Some(7));
    assert!(bob_key.gone(0..7) && bob_key.whole(7..195));
}

/// The tag covers the offset that a message was sent at, so it is authentic
/// there whatever offset it arrives with.
#[test]
fn full_scan_finds_an_unordered_message_whose_offset_is_wrong() {
    let (alice, bob) = alice_and_bob("scan-unordered", "200kB");
    let a = alice.send(&[], b"a");
    // Two cells, at offset 1024.
    let b = alice.send(&[], &[2; 1000]);
    let c = alice.send(&[], b"c");
    assert_eq!(bob.decrypt(&[], &a).ok().stdout(), b"a");
    // Restored before each case.
    let key = bob.receiving_key();
    let state = bob.keys_toml("alice");

    // Wrong offsets: a cell with other pad, one whose pad is gone, the last
    // cell of the key (no room for two), and cells past the end of the key,
    // up to the last that an offset can name.
    for (cell, why) in [
        (10, "message failed authentication"),
        (0, "the pad at offset 0 is erased (all zeros)"),
        (
            194,
            "the key has only 1024 bytes (1.02 kB) left at offset 198656",
        ),
        (1000, "past the end of the key"),
        (u32::MAX - 2, "past the end of the key"),
        (u32::MAX - 1, "past the end of the key"),
        (u32::MAX, "past the end of the key"),
    ] {
        key.restore_all();
        bob.set_keys_toml("alice", &state);
        let mut damaged = b.clone();
        damaged[..4].copy_from_slice(&cell.to_le_bytes());
        let at = u64::from(cell) * 1024;

        let err = bob.decrypt(&[], &damaged).refused();
        never_says(&err, "warning:");
        assert!(key.intact(), "cell {cell}");
        assert_eq!(bob.keys_toml("alice"), state, "cell {cell}");

        let run = bob.decrypt(&["--full-scan"], &damaged).ok();
        assert_eq!(run.stdout(), vec![2; 1000], "cell {cell}");
        let err = run.stderr();
        let tried = format!("warning: this message can't be decrypted at offset {at}: ");
        says(&err, &tried);
        says(&err, why);
        says(
            &err,
            &format!("warning: this message is authentic at offset 1024, not at offset {at}"),
        );
        assert_eq!(err.matches("warning:").count(), 2, "{err}");
        assert!(key.gone(0..3) && key.whole_from(3), "cell {cell}");
        assert_eq!(bob.offset("alice", "k1"), Some(3), "cell {cell}");
    }

    key.restore_all();
    bob.set_keys_toml("alice", &state);
    let run = bob.decrypt(&["--full-scan"], &b).ok().quiet();
    assert_eq!(run.stdout(), vec![2; 1000]);
    assert_eq!(bob.decrypt(&[], &c).ok().stdout(), b"c");
    assert_eq!(bob.offset("alice", "k1"), Some(4));
}

/// A message in a file is read again for every cell where it is tried, with
/// that cell in place of the offset that it states.
#[test]
fn full_scan_tries_a_message_that_is_read_from_a_file() {
    let (alice, bob) = alice_and_bob("scan-file", "200kB");
    let key = bob.receiving_key();
    let _a = alice.send(&[], b"a");
    // Two cells, at offset 1024.
    let mut damaged = alice.send(&[], &[2; 1000]);
    damaged[..4].copy_from_slice(&10u32.to_le_bytes());
    fs::write(bob.file("damaged.enc"), &damaged).unwrap();

    let err = bob.decrypt(&["damaged.enc"], b"").refused();
    says(&err, "message failed authentication");
    assert!(key.intact());
    let run = bob.decrypt(&["damaged.enc", "--full-scan"], b"").ok();
    assert_eq!(run.stdout(), vec![2; 1000]);
    says(
        &run.stderr(),
        "warning: this message is authentic at offset 1024, not at offset 10240",
    );
    assert!(key.whole(0..1) && key.gone(1..3) && key.whole_from(3));
    assert_eq!(bob.offset("alice", "k1"), Some(3));
    // The file is as it came.
    assert_eq!(fs::read(bob.file("damaged.enc")).unwrap(), damaged);
}

#[test]
fn full_scan_starts_from_an_offset_that_was_given() {
    let me = alone("scan-given");
    me.generate(&["pad.key", "--size", "50kB", "--skip-tests"])
        .ok();
    fs::copy(me.file("pad.key"), me.file("copy.key")).unwrap();
    let copy = KeyFile::at(me.file("copy.key"));
    let encrypt = |flags: &[&str], data: &[u8]| {
        let args = [&["encrypt", "pad.key"], flags].concat();
        me.run(&args, data).ok().stdout()
    };
    let decrypt = |flags: &[&str], message: &[u8]| {
        let args = [&["decrypt", "copy.key"], flags].concat();
        me.run(&args, message)
    };
    let one = encrypt(&["--offset", "3072", "--sequential"], b"one");
    let two = encrypt(&["--offset", "5120", "--sequential"], b"two");
    let three = encrypt(&["--offset", "7168"], b"three");

    // A key file has no stored offset, and `--full-scan` is no substitute
    // for one.
    let err = decrypt(SCAN, &one).code(1).stderr();
    says(&err, "a sequential message needs --offset");
    says(
        &err,
        "With --full-scan, that is only where the search starts",
    );

    decrypt(&["--offset", "0"], &one).code(1);
    let run = decrypt(&["--offset", "0", "--full-scan"], &one).ok();
    assert_eq!(run.stdout(), b"one");
    let err = run.stderr();
    says(
        &err,
        "can't be decrypted at offset 0: message failed authentication",
    );
    says(&err, "authentic at offset 3072, not at offset 0");
    assert_eq!(err.matches("warning:").count(), 2, "{err}");

    let run = decrypt(&["--offset", "1024000", "--full-scan"], &two).ok();
    assert_eq!(run.stdout(), b"two");
    let err = run.stderr();
    says(&err, "offset 1024000 is past the end of the key");
    says(&err, "authentic at offset 5120");

    let mut damaged = three.clone();
    damaged[..4].copy_from_slice(&2u32.to_le_bytes());
    decrypt(&[], &damaged).code(1);
    let run = decrypt(&["--full-scan"], &damaged).ok();
    assert_eq!(run.stdout(), b"three");
    let err = run.stderr();
    says(&err, "authentic at offset 7168, not at offset 2048");

    for cell in 0..48 {
        match cell {
            3 | 5 | 7 => assert!(copy.gone(cell..cell + 1), "cell {cell}"),
            _ => assert!(copy.whole(cell..cell + 1), "cell {cell}"),
        }
    }
}

#[test]
fn full_scan_looks_behind_a_place_at_the_end_of_the_key() {
    let (alice, bob) = alice_and_bob("scan-end", "4096");
    // Two cells, then one each: all four of the key's.
    let x = alice.send(SEQ, &[7; 1000]);
    let y = alice.send(SEQ, b"y");
    let z = alice.send(SEQ, b"z");
    assert_eq!(bob.decrypt(&["--offset", "2048"], &y).ok().stdout(), b"y");
    assert_eq!(bob.decrypt(SEQ, &z).ok().stdout(), b"z");
    assert_eq!(bob.offset("alice", "k1"), Some(4));

    let suggestion = "needs --offset or --full-scan, unless";
    let err = bob.decrypt(SEQ, &x).code(1).stderr();
    says(&err, "has only 0 bytes (0 B) left at offset 4096");
    says(&err, suggestion);
    let run = bob.decrypt(SCAN, &x).ok();
    assert_eq!(run.stdout(), vec![7; 1000]);
    let err = run.stderr();
    says(
        &err,
        "can't be decrypted at offset 4096: message needs 2048 bytes of pad (2.04 kB), but the \
         key has only 0 bytes (0 B) left at offset 4096, where the next sequential message is \
         expected",
    );
    says(&err, "authentic at offset 0, not at offset 4096");
    assert_eq!(bob.offset("alice", "k1"), Some(4));
    assert_eq!(bob.receiving_key().read(), [0; 4096]);

    let err = bob.decrypt(SCAN, &x).refused();
    says(
        &err,
        "--full-scan did not find this message: there is no other offset",
    );
    says(&err, "needs --offset, unless");
    never_says(&err, suggestion);
}

#[test]
fn full_scan_finishes_an_interrupted_destruction_where_it_finds_one() {
    let (alice, bob) = alice_and_bob("scan-interrupted", "200kB");
    let bob_key = bob.receiving_key();
    // 2000 bytes make a message that is padded to 2048: three cells. Then one.
    let x = alice.send(SEQ, &[9; 2000]);
    let y = alice.send(SEQ, b"y");
    assert_eq!(bob.decrypt(SEQ, &x).ok().stdout(), vec![9; 2000]);
    assert_eq!(bob.decrypt(SEQ, &y).ok().stdout(), b"y");
    assert_eq!(bob.offset("alice", "k1"), Some(4));

    // As if destroying the pad of `x` had been interrupted once the MAC
    // bytes of its last cell were zeroed.
    bob_key.restore(0..3);
    bob_key.zero_mac_keys(&[2]);

    // A forgery is authentic nowhere, so nothing is written to the key: not
    // even to the cell that has lost its MAC bytes, which the scan passes
    // over.
    let interrupted = bob_key.read();
    let mut forged = x.clone();
    forged[30] ^= 1;
    let err = bob.decrypt(SCAN, &forged).refused();
    says(&err, "--full-scan did not find this message");
    assert!(bob_key.read() == interrupted, "the key was written to");

    let err = bob.decrypt(SCAN, &x).refused();
    says(
        &err,
        "warning: this message can't be decrypted at offset 4096",
    );
    says(
        &err,
        "error: this message is authentic at offset 0, but the pad at offset 2048 is erased \
         (all zeros)",
    );
    says(&err, "was interrupted while erasing");
    never_says(&err, "did not find");
    assert!(bob_key.gone(0..4) && bob_key.whole_from(4));
    assert_eq!(bob.offset("alice", "k1"), Some(4));

    let err = bob.decrypt(SCAN, &x).code(1).stderr();
    says(&err, "--full-scan did not find this message");
    never_says(&err, "was interrupted while erasing");
}

/// The tag covers the offset, so such a message is authentic nowhere else:
/// with some of its pad gone, it is refused as it is without the flag.
#[test]
fn full_scan_does_not_look_for_a_message_that_is_authentic_where_it_is_tried() {
    let (alice, bob) = alice_and_bob("scan-authentic", "200kB");
    let bob_key = bob.receiving_key();
    // Three cells each: 2000 bytes make a message that is padded to 2048.
    let unordered = alice.send(&[], &[9; 2000]);
    let sequential = alice.send(SEQ, &[8; 2000]);
    // As if destroying the pad in `cells` had been interrupted once the MAC
    // bytes of the last of them were zeroed.
    let interrupt = |cells: Range<usize>| {
        bob_key.restore(cells.clone());
        bob_key.zero_mac_keys(&[cells.end - 1]);
    };
    // Asserts that the message is refused as authentic at `at`, and that
    // afterwards `cells` are gone and the cells after them unchanged.
    let refused = |flags: &[&str], message: &[u8], at: usize, cells: Range<usize>| {
        let err = bob.decrypt(flags, message).refused();
        let gone = (cells.end - 1) * 1024;
        assert!(
            err.contains(&format!(
                "error: this message is authentic at offset {at}, but the pad at offset {gone} \
                 is erased (all zeros), so it can't be decrypted: it or a copy of it was \
                 decrypted before"
            )) && err.contains("was interrupted while erasing"),
            "{flags:?}: {err}"
        );
        // No warning, so no scan. Nor is one suggested.
        assert!(!err.contains("warning:"), "{flags:?}: {err}");
        assert!(!err.contains("--full-scan"), "{flags:?}: {err}");
        assert!(
            bob_key.gone(cells.clone()) && bob_key.whole_from(cells.end),
            "{flags:?}"
        );
    };

    // The stored offset moves past a message that was authentic, as if it
    // had been decrypted: its sender's next one starts after it.
    for flags in [&[][..], &["--full-scan"]] {
        bob.set_keys_toml("alice", "[recv]\n");
        interrupt(0..3);
        refused(flags, &unordered, 0, 0..3);
        assert_eq!(bob.offset("alice", "k1"), Some(3));
    }

    // The stored offset is just past the sequential message, as when it was
    // the last one received, so trying it where it was sent takes `--offset`.
    bob.set_keys_toml("alice", "[recv]\nk1 = 6\n");
    for flags in [
        &["--offset", "3072"][..],
        &["--offset", "3072", "--full-scan"],
    ] {
        interrupt(3..6);
        refused(flags, &sequential, 3072, 3..6);
        assert_eq!(bob.offset("alice", "k1"), Some(6));
    }
    interrupt(3..6);
    let before = bob_key.read();
    let err = bob.decrypt(SEQ, &sequential).code(1).stderr();
    says(&err, "message failed authentication");
    says(
        &err,
        "tried at offset 6144, where the next sequential message",
    );
    says(&err, "use --full-scan to try it");
    never_says(&err, "is authentic at");
    assert_eq!(bob_key.read(), before);
    let err = bob.decrypt(SCAN, &sequential).code(1).stderr();
    says(
        &err,
        "warning: this message can't be decrypted at offset 6144",
    );
    says(
        &err,
        "error: this message is authentic at offset 3072, but the pad at offset 5120",
    );
    says(&err, "was interrupted while erasing");
    assert!(bob_key.gone(3..6));

    // With all of its pad gone it is authentic nowhere, and is looked for
    // like any other message.
    let err = bob.decrypt(SCAN, &sequential).code(1).stderr();
    says(
        &err,
        "warning: this message can't be decrypted at offset 6144",
    );
    says(&err, "--full-scan did not find this message");
}
