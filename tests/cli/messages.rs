//! Messages: round trips in both formats, offset tracking in `keys.toml`, key
//! files, and messages that aren't authentic.

use super::{KeyFile, SEQ, alice_and_bob, alone, files_in, sample, says};
use std::fs;

#[test]
fn unordered_round_trip_advances_offset() {
    let (alice, bob) = alice_and_bob("unordered", "200kB");

    let first = alice.send(&[], b"hello bob");
    assert_eq!(&first[..4], &0u32.to_le_bytes());
    // 4 (offset) + 4 (length) + 9 + 16 (tag) = 33 bytes, padded to 64.
    assert_eq!(first.len(), 64);
    // The data, after the offset and the encrypted length, isn't in the clear.
    assert_ne!(&first[8..17], b"hello bob");

    let second = alice.send(&[], b"again");
    assert_eq!(
        &second[..4],
        // The offset field counts cells, as `keys.toml` does.
        &1u32.to_le_bytes(),
        "second message must use fresh pad"
    );
    assert_eq!(alice.offset("bob", "k1"), Some(2));

    assert_eq!(bob.decrypt(&[], &second).ok().stdout(), b"again");
    // The stored offset follows the latest message, not the last one read.
    assert_eq!(bob.offset("alice", "k1"), Some(2));
    assert_eq!(bob.decrypt(&[], &first).ok().stdout(), b"hello bob");
    assert_eq!(bob.offset("alice", "k1"), Some(2));

    let listing = alice.run(&["keys", "bob", "list"], b"").ok().text();
    says(&listing, "k1");
    // 2 of 195 whole cells. The 320 bytes after them are never used, so they
    // don't count as remaining.
    says(&listing, "1.03% used (197 kB remaining)");
    let listing = bob.run(&["keys", "alice", "list"], b"").ok().text();
    says(&listing, "Receiving keys:\n  k1");
}

#[test]
fn files_and_output_flag() {
    let (alice, bob) = alice_and_bob("files", "200kB");
    let message = sample(5000);
    fs::write(alice.file("msg.bin"), &message).unwrap();
    alice.encrypt(&["msg.bin", "-o", "msg.enc"], b"").ok();
    fs::copy(alice.file("msg.enc"), bob.file("msg.enc")).unwrap();
    bob.decrypt(&["msg.enc", "--output", "msg.out"], b"").ok();
    assert_eq!(fs::read(bob.file("msg.out")).unwrap(), message);
}

/// A file is read as it is encrypted or decrypted, in parts that are a
/// megabyte of pad each, and is the same for it however many parts it
/// takes. So is a block of text, which is written as it is encrypted.
#[test]
fn a_file_of_several_megabytes_comes_back() {
    let (alice, bob) = alice_and_bob("large", "9MB");
    let alice_key = alice.sending_key();
    let bob_key = bob.receiving_key();
    let data = sample(2_500_000);
    fs::write(alice.file("big.bin"), &data).unwrap();

    // 2500024 bytes are padded to 2555904 as binary, which takes 2577 cells.
    let mut used = 0;
    for flags in [&[][..], &["--sequential"], &["--armor", "--checksum"]] {
        let sent = [&["big.bin", "-o", "big.enc"], flags].concat();
        alice.encrypt(&sent, b"").ok().quiet();
        used += 2577;
        assert_eq!(alice.offset("bob", "k1"), Some(used as u32), "{flags:?}");
        assert!(alice_key.gone(0..used) && alice_key.whole_from(used));
        fs::copy(alice.file("big.enc"), bob.file("big.enc")).unwrap();

        // A block of text states its format. A binary message doesn't.
        let sequential = flags == ["--sequential"];
        let flag: &[&str] = if sequential { &["--sequential"] } else { &[] };
        let received = [&["big.enc", "-o", "big.out"], flag].concat();
        bob.decrypt(&received, b"").ok().quiet();
        let out = fs::read(bob.file("big.out")).unwrap();
        assert!(out == data, "{flags:?}: the data came back wrong");
        assert_eq!(bob.offset("alice", "k1"), Some(used as u32), "{flags:?}");
        assert!(bob_key.gone(0..used) && bob_key.whole_from(used));
    }
    let block = fs::read_to_string(alice.file("big.enc")).unwrap();
    assert!(block.starts_with("--- BEGIN PADDY MESSAGE ---\n"));
    assert!(block.ends_with("\n--- END PADDY MESSAGE ---\n"));
    says(&block, "\n--- CHECKSUM ");
}

/// A file is read as it is needed, and an output file is written as its
/// contents come. Where the two are one file, all of it is read first.
#[test]
fn a_file_can_be_its_own_output() {
    let (alice, bob) = alice_and_bob("in-place", "4MB");
    // More than is encrypted in one part.
    let data = sample(1_500_000);

    fs::write(alice.file("doc"), &data).unwrap();
    alice.encrypt(&["doc", "-o", "doc"], b"").ok();
    let message = fs::read(alice.file("doc")).unwrap();
    assert!(message.len() > data.len());
    // Under another name, too.
    #[cfg(unix)]
    {
        fs::write(alice.file("doc"), &data).unwrap();
        fs::hard_link(alice.file("doc"), alice.file("link")).unwrap();
        alice.encrypt(&["doc", "-o", "link", "--armor"], b"").ok();
        let block = fs::read_to_string(alice.file("doc")).unwrap();
        assert!(block.ends_with("\n--- END PADDY MESSAGE ---\n"));
        fs::write(bob.file("block"), block).unwrap();
    }

    fs::write(bob.file("doc"), &message).unwrap();
    bob.decrypt(&["doc", "-o", "doc"], b"").ok();
    assert!(fs::read(bob.file("doc")).unwrap() == data);
    #[cfg(unix)]
    {
        bob.decrypt(&["block", "-o", "block"], b"").ok();
        assert!(fs::read(bob.file("block")).unwrap() == data);
    }
}

/// A file is encrypted as it was when the command opened it, even if it has
/// grown by the time its pad is erased: here, while the command waits for a
/// key that is in use. The message is sized before that, from the file's
/// length, and is written once the pad is gone.
#[test]
fn a_file_that_grows_while_its_key_is_waited_for_is_encrypted_whole() {
    use std::io::Write;
    use std::time::Duration;

    let (alice, bob) = alice_and_bob("input-grows", "200kB");
    let key = alice.sending_key();
    let data = b"hello world";
    let more = [b'!'; 40];
    for (flags, out) in [
        (&[][..], "binary.enc"),
        (&["--armor"][..], "armor.enc"),
        (&["--paper"][..], "paper.enc"),
    ] {
        fs::write(alice.file("growing"), data).unwrap();
        // As another `paddy` holds a key that it is using.
        let held = fs::File::open(&key.path).unwrap();
        held.lock().unwrap();
        let args = [&["encrypt", "bob:k1", "growing", "-o", out], flags].concat();
        let mut child = alice.command(&args).spawn().unwrap();
        drop(child.stdin.take());
        // Time to open the file and to get as far as the key.
        std::thread::sleep(Duration::from_millis(500));
        let exited = child.try_wait().unwrap();
        assert!(exited.is_none(), "{flags:?}: the key wasn't waited for");
        let mut growing = fs::OpenOptions::new()
            .append(true)
            .open(alice.file("growing"))
            .unwrap();
        growing.write_all(&more).unwrap();
        drop(held);

        let run = child.wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&run.stderr);
        assert!(run.status.success(), "{flags:?}: {err}");
        let message = fs::read(alice.file(out)).unwrap();
        let received = bob.decrypt(&[], &message).ok().stdout();
        // (All of the longer file, if the command was slow to open it: that
        // is a message that was sized from what went into it, too.)
        let grown = [&data[..], &more].concat();
        assert!(received == data || received == grown, "{flags:?}");
    }
}

#[test]
fn sequential_chain_tracks_offsets_on_both_sides() {
    let (alice, bob) = alice_and_bob("sequential", "200kB");
    let bob_key = bob.receiving_key();

    let messages = [b"one".as_slice(), b"two two", b"three three three"];
    let encrypted: Vec<Vec<u8>> = messages.iter().map(|m| alice.send(SEQ, m)).collect();
    // No offset field: 4 (length) + 3 + 16 (tag) = 23 bytes, padded to 64.
    assert_eq!(encrypted[0].len(), 64);

    for (msg, enc) in messages.iter().zip(&encrypted) {
        let out = bob.decrypt(SEQ, enc).ok().stdout();
        assert_eq!(&out, msg);
    }
    let expected_next = 3; // one cell each
    assert_eq!(bob.offset("alice", "k1"), Some(expected_next));
    assert_eq!(alice.offset("bob", "k1"), Some(expected_next));

    // With its pad restored, an old message decrypts at an explicit offset, and
    // doesn't move the stored offset back.
    bob_key.restore_all();
    let out = bob
        .decrypt(&["--offset", "1024"], &encrypted[1])
        .ok()
        .stdout();
    assert_eq!(out, b"two two");
    assert_eq!(bob.offset("alice", "k1"), Some(expected_next));

    // `encrypted[2]` is at 2048, not 0.
    bob.decrypt(&["--offset", "0"], &encrypted[2]).code(1);
}

#[test]
fn mixed_formats_and_missing_messages() {
    let (alice, bob) = alice_and_bob("mixed", "200kB");
    // The unordered message advances the stored offset too, so `c` is expected
    // right after it.
    let a = alice.send(SEQ, b"a");
    let b = alice.send(&[], b"b");
    let c = alice.send(SEQ, b"c");
    assert_eq!(bob.decrypt(SEQ, &a).ok().stdout(), b"a");
    assert_eq!(bob.decrypt(&[], &b).ok().stdout(), b"b");
    assert_eq!(bob.offset("alice", "k1"), Some(2));
    assert_eq!(bob.decrypt(SEQ, &c).ok().stdout(), b"c");

    let _lost = alice.send(SEQ, b"lost");
    let e = alice.send(SEQ, b"e");
    let f = alice.send(SEQ, b"f");
    let err = bob.decrypt(SEQ, &e).refused();
    says(&err, "tried at offset 3072");
    says(&err, "--offset");
    assert_eq!(bob.offset("alice", "k1"), Some(3));
    assert_eq!(bob.decrypt(&["--offset", "4096"], &e).ok().stdout(), b"e");
    assert_eq!(bob.decrypt(SEQ, &f).ok().stdout(), b"f");
    assert_eq!(bob.offset("alice", "k1"), Some(6));
}

#[test]
fn an_unordered_message_puts_a_sequential_chain_back_in_step() {
    let (alice, bob) = alice_and_bob("resync", "200kB");

    let a = alice.send(SEQ, b"a");
    let _lost = alice.send(SEQ, b"lost");
    let c = alice.send(SEQ, b"c");
    assert_eq!(bob.decrypt(SEQ, &a).ok().stdout(), b"a");
    let err = bob.decrypt(SEQ, &c).refused();
    says(&err, "an unordered message from the sender");
    assert_eq!(bob.offset("alice", "k1"), Some(1));

    let fix = alice.send(&[], b"back in step");
    assert_eq!(&fix[..4], &3u32.to_le_bytes());
    assert_eq!(bob.decrypt(&[], &fix).ok().stdout(), b"back in step");
    assert_eq!(bob.offset("alice", "k1"), Some(4));
    let d = alice.send(SEQ, b"d");
    assert_eq!(bob.decrypt(SEQ, &d).ok().stdout(), b"d");
    assert_eq!(bob.offset("alice", "k1"), Some(5));
    assert_eq!(alice.offset("bob", "k1"), Some(5));
    assert_eq!(bob.decrypt(&["--offset", "2048"], &c).ok().stdout(), b"c");
    assert_eq!(bob.offset("alice", "k1"), Some(5));

    // Without `keys.toml` the receiver expects the next message at 0, where the
    // pad is destroyed.
    fs::remove_file(bob.dir.join("alice/keys.toml")).unwrap();
    let e = alice.send(SEQ, b"e");
    let err = bob.decrypt(SEQ, &e).refused();
    says(&err, "lost its place");
    says(&err, "an unordered message from the sender");
    let fix = alice.send(&[], b"found it");
    assert_eq!(bob.decrypt(&[], &fix).ok().stdout(), b"found it");
    assert_eq!(bob.offset("alice", "k1"), Some(7));
    let f = alice.send(SEQ, b"f");
    assert_eq!(bob.decrypt(SEQ, &f).ok().stdout(), b"f");
    assert_eq!(bob.offset("alice", "k1"), Some(8));

    // Likewise with the record set back to a cell whose pad is destroyed.
    bob.set_keys_toml("alice", "[recv]\nk1 = 6\n");
    let g = alice.send(SEQ, b"g");
    let err = bob.decrypt(SEQ, &g).refused();
    says(&err, "the pad at offset 6144 is erased (all zeros)");
    says(&err, "lost its place");
    assert_eq!(bob.offset("alice", "k1"), Some(6));
    let fix = alice.send(&[], b"and again");
    assert_eq!(bob.decrypt(&[], &fix).ok().stdout(), b"and again");
    assert_eq!(bob.offset("alice", "k1"), Some(10));
    let h = alice.send(SEQ, b"h");
    assert_eq!(bob.decrypt(SEQ, &h).ok().stdout(), b"h");

    // The stored offset only moves forward, so a late unordered message doesn't
    // put the chain out of step.
    let early = alice.send(&[], b"early");
    let late = alice.send(&[], b"late");
    let i = alice.send(SEQ, b"i");
    assert_eq!(bob.decrypt(&[], &late).ok().stdout(), b"late");
    assert_eq!(bob.offset("alice", "k1"), Some(13));
    assert_eq!(bob.decrypt(&[], &early).ok().stdout(), b"early");
    assert_eq!(bob.offset("alice", "k1"), Some(13));
    assert_eq!(bob.decrypt(SEQ, &i).ok().stdout(), b"i");
    assert_eq!(bob.offset("alice", "k1"), Some(14));
    assert_eq!(alice.offset("bob", "k1"), Some(14));
}

/// A message is decrypted wherever it is in the key, with nothing said about
/// the ones before it that haven't arrived: the pad that they used stays as
/// it is, for when they do.
#[test]
fn a_message_is_decrypted_past_others_that_have_not_arrived() {
    let (alice, bob) = alice_and_bob("missing", "200kB");
    let bob_key = bob.receiving_key();

    let one = alice.send(SEQ, b"one");
    // Two cells (a 1008-byte body).
    let two = alice.send(SEQ, &[2; 1000]);
    let three = alice.send(&[], b"three");
    let four = alice.send(SEQ, b"four");
    let run = bob.decrypt(&[], &three).ok().quiet();
    assert_eq!(run.stdout(), b"three");
    assert_eq!(bob.offset("alice", "k1"), Some(4));
    assert!(bob_key.whole(0..3) && bob_key.gone(3..4));
    let run = bob.decrypt(SEQ, &four).ok().quiet();
    assert_eq!(run.stdout(), b"four");

    // The late ones decrypt behind the stored offset, which stays.
    let run = bob.decrypt(&["--offset", "1024"], &two).ok().quiet();
    assert_eq!(run.stdout(), vec![2; 1000]);
    let run = bob.decrypt(&["--offset", "0"], &one).ok().quiet();
    assert_eq!(run.stdout(), b"one");
    assert_eq!(bob.offset("alice", "k1"), Some(5));
    assert!(bob_key.gone(0..5) && bob_key.whole_from(5));

    // An inauthentic message moves nothing.
    let _skipped = alice.send(&[], b"skipped");
    let ahead = alice.send(&[], b"ahead");
    let mut forged = ahead.clone();
    *forged.last_mut().unwrap() ^= 1;
    bob.decrypt(&[], &forged).code(1).quiet();
    assert_eq!(bob.offset("alice", "k1"), Some(5));
    let run = bob.decrypt(&[], &ahead).ok().quiet();
    assert_eq!(run.stdout(), b"ahead");
    assert_eq!(bob.offset("alice", "k1"), Some(7));
}

#[test]
fn explicit_offset_warnings() {
    let (alice, _bob) = alice_and_bob("offsets", "200kB");
    alice.encrypt(&[], &[0; 100]).ok();
    let err = alice.encrypt(&["--offset", "4096"], b"x").ok().stderr();
    says(
        &err,
        "--offset 4096 is used instead of this key's next unused offset (1024)",
    );
    assert_eq!(alice.offset("bob", "k1"), Some(5));
    // An offset before the stored one warns of reuse, even for cell 2, which
    // was skipped and still has its pad.
    let err = alice.encrypt(&["--offset", "2048"], b"x").ok().stderr();
    says(&err, "used twice exposes both messages");
    assert_eq!(alice.offset("bob", "k1"), Some(5));
    // Cell 0 was used and destroyed: there the warning precedes a refusal.
    let err = alice.encrypt(&["--offset", "0"], b"x").refused();
    says(&err, "used twice exposes both messages");
    says(&err, "erased");

    // 5000 isn't a cell boundary: a usage error, which names the next one.
    let err = alice.encrypt(&["--offset", "5000"], b"x").code(2).stderr();
    says(&err, "--offset");
    says(&err, "is not a multiple of 1024 bytes");
    says(&err, "5120");
    assert_eq!(alice.offset("bob", "k1"), Some(5));
}

#[test]
fn unknown_usage_is_never_assumed_to_be_zero() {
    let (alice, bob) = alice_and_bob("usage", "200kB");
    assert_eq!(alice.offset("bob", "k1"), Some(0));
    assert_eq!(bob.offset("alice", "k1"), Some(0));
    alice.encrypt(&[], b"one").ok();
    assert_eq!(alice.offset("bob", "k1"), Some(1));

    // With the record lost (file or entry), encryption must not restart at 0.
    for lost in [None, Some("[send]\n\n[recv]\n")] {
        match lost {
            None => fs::remove_file(alice.dir.join("bob/keys.toml")).unwrap(),
            Some(text) => alice.set_keys_toml("bob", text),
        }
        let err = alice.encrypt(&[], b"two").refused();
        says(&err, "has no entry under [send]");
        let listing = alice.run(&["keys", "bob", "list"], b"").ok().text();
        says(&listing, "usage not recorded");
    }

    let enc = alice.send(&["--offset", "1024"], b"two");
    assert_eq!(&enc[..4], &1u32.to_le_bytes());
    assert_eq!(alice.offset("bob", "k1"), Some(2));
    let enc = alice.send(&[], b"three");
    assert_eq!(&enc[..4], &2u32.to_le_bytes());

    // A non-integer entry is refused, not rounded, and left as it is.
    let edited = "[send]\nk1 = 3.5\n";
    alice.set_keys_toml("bob", edited);
    for flags in [&[][..], SEQ] {
        let err = alice.encrypt(flags, b"four").refused();
        says(&err, "keys.toml");
        assert_eq!(alice.keys_toml("bob"), edited);
    }
    alice.set_keys_toml("bob", "[send]\nk1 = 3\n");
    let enc = alice.send(&[], b"four");
    assert_eq!(&enc[..4], &3u32.to_le_bytes());
    assert_eq!(alice.offset("bob", "k1"), Some(4));
    assert_eq!(bob.decrypt(&[], &enc).ok().stdout(), b"four");
}

#[test]
fn a_misspelt_table_in_keys_toml_is_not_dropped() {
    let (alice, bob) = alice_and_bob("misspelt", "200kB");
    alice.encrypt(&[], b"one").ok();
    let misspelt = "[sent]\nk1 = 1\n\n[recv]\n";
    alice.set_keys_toml("bob", misspelt);

    let err = alice.encrypt(&[], b"two").refused();
    says(&err, "keys.toml");
    says(&err, "unknown field `sent`");
    // Every command that would save the file fails first.
    alice
        .generate(&["bob:k2", "--size", "10kB", "--skip-tests"])
        .code(1);
    let export = bob.file("back.pad");
    let export = export.to_str().unwrap();
    bob.generate(&["alice:back", export, "--size", "10kB", "--skip-tests"])
        .ok();
    alice
        .import("bob", "back", export, &["--skip-tests"])
        .code(1);
    alice
        .run(&["keys", "bob", "rename", "k1", "main"], b"")
        .code(1);
    alice
        .run(&["keys", "bob", "delete", "k1", "--yes"], b"")
        .code(1);
    assert_eq!(alice.keys_toml("bob"), misspelt);
    assert!(alice.dir.join("bob/send/k1").exists());

    // `keys edit` reports it and offers to reopen the editor ("n" declines).
    #[cfg(unix)]
    {
        use super::script;
        let misspell = r#"printf '[sent]\nk1 = 1\n' > "$1""#;
        let editor = script(&alice.work, "misspell.sh", misspell);
        let err = alice
            .run_with(
                &["keys", "bob", "edit"],
                b"n\n",
                &[("EDITOR", editor.to_str().unwrap())],
            )
            .ok()
            .stderr();
        says(&err, "is not valid");
        says(&err, "unknown field `sent`");
    }

    alice.set_keys_toml("bob", "[send]\nk1 = 1\n");
    let enc = alice.send(&[], b"two");
    assert_eq!(&enc[..4], &1u32.to_le_bytes());
}

#[test]
fn key_exhaustion_and_bounds() {
    // 3500 bytes: three cells, and 428 bytes that can't hold a message.
    let (alice, bob) = alice_and_bob("exhaustion", "3500");
    let first = alice.send(&[], &[1; 100]);
    assert_eq!(alice.offset("bob", "k1"), Some(1));
    // 1961 bytes of data make a 1985-byte message, padded to 2048. Its body
    // (all but the 4-byte offset and 16-byte tag) is 2028 bytes: three cells of
    // 992 encryption bytes, and two are left.
    let err = alice.encrypt(&[], &[1; 1961]).code(1).stderr();
    says(&err, "left at offset 1024");
    assert_eq!(alice.offset("bob", "k1"), Some(1));
    // One byte less makes 1984, a multiple of 64, whose 1964-byte body fits in
    // two cells.
    let second = alice.send(&[], &[2; 1960]);
    assert_eq!(second.len(), 1984);
    assert_eq!(alice.offset("bob", "k1"), Some(3));
    assert_eq!(bob.decrypt(&[], &second).ok().stdout(), vec![2; 1960]);
    let err = alice.encrypt(&[], b"x").code(1).stderr();
    says(&err, "left at offset 3072");
    alice.encrypt(&[], b"").code(1);
    assert_eq!(alice.offset("bob", "k1"), Some(3));

    // Cells past the key's three: the partial cell that it ends in, one far
    // beyond, and the last two that an offset can name.
    let mut bad = first.clone();
    for (cell, why) in [
        (3u32, "the key has only 0 bytes (0 B) left at offset 3072"),
        (1000, "offset 1024000 is past the end of the key"),
        (u32::MAX - 1, "is past the end of the key"),
        (u32::MAX, "offset 4398046510080 is past the end of the key"),
    ] {
        bad[..4].copy_from_slice(&cell.to_le_bytes());
        let err = bob.decrypt(&[], &bad).code(1).stderr();
        assert!(err.contains(why), "cell {cell}: {err}");
    }
    bob.decrypt(&["--offset", "4096"], &first[4..]).code(1);

    // A recorded offset past the key's end is listed as such, at 100% used.
    let listing = || alice.run(&["keys", "bob", "list"], b"").ok().text();
    let listed = listing();
    says(&listed, "100.00% used (0 B remaining)");
    alice.set_keys_toml("bob", "[send]\nk1 = 4\n");
    let listed = listing();
    says(
        &listed,
        "100.00% used (0 B remaining; the recorded offset, 4096, is past the end of the key)",
    );
    let err = alice.encrypt(&[], b"x").code(1).stderr();
    says(&err, "past the end of the key");
}

#[test]
fn long_messages_span_cells() {
    let (alice, bob) = alice_and_bob("cells", "200kB");
    let pad = alice.sending_key().read();
    // 2000 bytes of data make a 2024-byte message, padded to 2048. Its
    // 2028-byte body (all but the offset and the tag) spans three cells of 992
    // encryption bytes.
    let message: Vec<u8> = (0..2000u32).map(|i| (i % 251) as u8).collect();
    let enc = alice.send(&[], &message);
    assert_eq!(enc.len(), 2048);
    assert_eq!(alice.offset("bob", "k1"), Some(3));
    assert_eq!(bob.decrypt(&[], &enc).ok().stdout(), message);
    let next = alice.send(&[], b"next");
    assert_eq!(&next[..4], &3u32.to_le_bytes());

    // The body is XORed with each cell's 992 encryption bytes in order,
    // skipping the 32 MAC bytes that start every cell. The padding is zeros.
    let mut plain = 2000u32.to_le_bytes().to_vec();
    plain.extend_from_slice(&message);
    plain.resize(2048 - 4 - 16, 0);
    let body = &enc[4..enc.len() - 16];
    assert_eq!(body.len(), plain.len());
    for (i, (c, p)) in body.iter().zip(&plain).enumerate() {
        let at = i / 992 * 1024 + 32 + i % 992;
        assert_eq!(c ^ p, pad[at], "body byte {i}");
    }
}

#[test]
fn key_files_without_contacts() {
    let me = alone("keyfiles");
    // Without `--entropy-file` the only source is the CPU's hardware random
    // number generator, which the machine may lack.
    let run = me.run(
        &["generate", "pad.key", "--size", "50kB", "--skip-tests"],
        b"",
    );
    let err = run.stderr();
    if run.out.status.success() {
        says(&err, "from the CPU's hardware random number generator");
        assert_eq!(fs::metadata(me.file("pad.key")).unwrap().len(), 50_000);
        fs::remove_file(me.file("pad.key")).unwrap();
    } else {
        run.code(1);
        says(&err, "hardware random number generator");
        says(&err, "--entropy-file");
    }
    assert_eq!(
        files_in(&me.work),
        0,
        "a key or a temp file was left behind"
    );

    me.generate(&["pad.key", "--size", "50kB", "--skip-tests"])
        .ok();
    assert_eq!(fs::metadata(me.file("pad.key")).unwrap().len(), 50_000);
    // No stray temp files.
    assert_eq!(files_in(&me.work), 1);

    // A key file has no usage record, and is never assumed to be unused.
    let err = me.run(&["encrypt", "pad.key"], b"untracked").refused();
    says(&err, "--offset is required");
    // Encrypting destroys the pad in `pad.key`, so decrypting needs a copy.
    fs::copy(me.file("pad.key"), me.file("copy.key")).unwrap();
    let enc = me
        .run(&["encrypt", "pad.key", "--offset", "0"], b"untracked")
        .ok()
        .stdout();
    assert_eq!(
        me.run(&["decrypt", "copy.key"], &enc).ok().stdout(),
        b"untracked"
    );

    let enc = me
        .run(
            &["encrypt", "pad.key", "--offset", "1024", "--sequential"],
            b"seq",
        )
        .ok()
        .stdout();
    // With a key file a sequential message needs `--offset`, whether
    // `--sequential` or its armor says that it is one.
    let armored = me
        .run(
            &[
                "encrypt",
                "pad.key",
                "--offset",
                "3072",
                "--sequential",
                "--armor",
            ],
            b"armored seq",
        )
        .ok()
        .stdout();
    for (args, message) in [
        (&["decrypt", "./copy.key", "--sequential"][..], &enc),
        (&["decrypt", "./copy.key"][..], &armored),
    ] {
        let err = me.run(args, message).refused();
        says(&err, "a sequential message needs --offset");
    }
    let off_a_cell = ["decrypt", "./copy.key", "--offset", "1000"];
    let err = me.run(&off_a_cell, &enc).code(2).stderr();
    says(&err, "is not a multiple of 1024 bytes");
    assert_eq!(
        me.run(&["decrypt", "./copy.key", "--offset", "3072"], &armored)
            .ok()
            .stdout(),
        b"armored seq"
    );
    assert_eq!(
        me.run(&["decrypt", "./copy.key", "--offset", "1024"], &enc)
            .ok()
            .stdout(),
        b"seq"
    );
    // The messages' cells (0, 1 and 3) are zeroed in both files: on encryption
    // in one, on decryption in the other.
    for key in ["pad.key", "copy.key"] {
        let pad = KeyFile::at(me.file(key));
        assert!(pad.gone(0..2) && !pad.gone(2..3), "{key}");
        assert!(pad.gone(3..4) && !pad.gone(4..5), "{key}");
    }
    me.run(&["decrypt", "./copy.key", "--offset", "1024"], &enc)
        .code(1);
    // A key file can't be both ends: encrypting destroys the pad that
    // decrypting needs.
    let enc = me
        .run(&["encrypt", "pad.key", "--offset", "2048"], b"gone")
        .ok()
        .stdout();
    let pad = KeyFile::at(me.file("pad.key"));
    assert!(pad.gone(0..4) && !pad.gone(4..5));
    let err = me.run(&["decrypt", "pad.key"], &enc).code(1).stderr();
    says(&err, "erased");
    assert_eq!(
        me.run(&["decrypt", "copy.key"], &enc).ok().stdout(),
        b"gone"
    );

    // No target; an invalid username (the error suggests `./Alice:k1` for a
    // file of that name); an unknown contact; an export path that exists.
    me.run(&["generate"], b"").code(1);
    let err = me
        .run(&["generate", "Alice:k1", "--size", "2kB"], b"")
        .code(1)
        .stderr();
    says(&err, "./Alice:k1");
    me.run(&["generate", "nobody:k1", "--size", "2kB"], b"")
        .code(1);
    me.run(
        &["generate", "pad.key", "--size", "2kB", "--skip-tests"],
        b"",
    )
    .code(1);
}

#[test]
fn a_message_that_fails_authentication_changes_nothing() {
    let (alice, bob) = alice_and_bob("junk", "200kB");
    let bob_key = bob.receiving_key();
    let sequential = alice.send(SEQ, b"real");
    let unordered = alice.send(&[], b"real");
    let state = bob.keys_toml("alice");

    // Data follows the 4-byte length, and the 4-byte offset if there is one.
    for (message, format, data_at) in [(&sequential, SEQ, 4), (&unordered, &[][..], 8)] {
        let mut forged = message.clone();
        forged[data_at + 2] ^= 1;
        let err = bob.decrypt(format, &forged).refused();
        assert!(err.contains("failed authentication"), "{format:?}: {err}");
        assert!(bob_key.intact(), "{format:?}");
        assert_eq!(bob.keys_toml("alice"), state, "{format:?}");
    }
    assert_eq!(bob.decrypt(SEQ, &sequential).ok().stdout(), b"real");
    assert_eq!(bob.decrypt(&[], &unordered).ok().stdout(), b"real");
}

#[test]
fn a_truncated_message_is_refused() {
    let (alice, bob) = alice_and_bob("truncated", "200kB");
    // 40 bytes of data make a 64-byte message with no padding, so a cut past
    // the tag removes data.
    let message = b"a message that takes no padding at all..";
    assert_eq!(message.len(), 40);
    let enc = alice.send(&[], message);
    assert_eq!(enc.len(), 64);
    let state = bob.keys_toml("alice");
    for cut in [1, 5, 16, 30, 60] {
        let err = bob.decrypt(&[], &enc[..enc.len() - cut]).refused();
        // A cut of 60 leaves less than a tag: "too short".
        assert!(
            err.contains("failed authentication") || err.contains("too short"),
            "{cut} bytes short: {err}"
        );
    }
    assert_eq!(bob.keys_toml("alice"), state);
    assert_eq!(bob.decrypt(&[], &enc).ok().stdout(), message);
}

#[test]
fn wrong_key_is_detected() {
    let (alice, bob) = alice_and_bob("wrongkey", "200kB");
    alice
        .generate(&["bob:other", "--size", "200kB", "--skip-tests"])
        .ok();
    let enc = alice
        .run(&["encrypt", "bob:other"], b"secret")
        .ok()
        .stdout();
    let err = bob.decrypt(&[], &enc).code(1).stderr();
    says(&err, "failed authentication");
}

#[test]
fn tampering_is_detected() {
    let (alice, bob) = alice_and_bob("tamper", "200kB");
    // The genuine message is decrypted last, so that the forgeries are refused
    // by the tag and not for destroyed pad.
    let enc = alice.send(&[], b"pay 100 to carol");

    // One bit flipped in each byte. In the offset, that may point past the key.
    for i in 0..enc.len() {
        let mut forged = enc.clone();
        forged[i] ^= 0x01;
        let err = bob.decrypt(&[], &forged).code(1).stderr();
        assert!(
            err.contains("failed authentication") || err.contains("past the end of the key"),
            "byte {i}: {err}"
        );
    }

    // A classic malleability attack: XOR in a known-plaintext difference.
    let mut forged = enc.clone();
    for (b, (x, y)) in forged[8..]
        .iter_mut()
        .zip(b"pay 100".iter().zip(b"pay 999"))
    {
        *b ^= x ^ y;
    }
    let err = bob.decrypt(&[], &forged).refused();
    says(&err, "failed authentication");

    // `seq` is in the second cell, at 1024.
    let seq = alice.send(SEQ, b"seq");
    let before = bob.keys_toml("alice");
    let mut forged = seq.clone();
    forged[20] ^= 0x80;
    bob.decrypt(&["--offset", "1024"], &forged).refused();
    assert_eq!(bob.keys_toml("alice"), before);
    // An unordered message without its offset isn't authentic as a sequential
    // one: the tag covers the format.
    let err = bob.decrypt(&["--offset", "0"], &enc[4..]).code(1).stderr();
    says(&err, "failed authentication");
    assert_eq!(
        bob.decrypt(&["--offset", "1024"], &seq).ok().stdout(),
        b"seq"
    );
    assert_eq!(bob.decrypt(&[], &enc).ok().stdout(), b"pay 100 to carol");
}
