//! Messages on paper: `encrypt --paper`, and reading a copy back.

use super::{SEQ, alice_and_bob, files_in, says};
use std::fs;

/// The lines of a paper block, without its labels and blank lines.
pub(super) fn paper_lines(block: &str) -> Vec<String> {
    block
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with("---"))
        .map(str::to_string)
        .collect()
}

/// A paper block with the label of `block` and these lines.
fn paper_block(block: &str, lines: &[String]) -> String {
    let begin = block.lines().next().unwrap();
    let end = begin.replace("BEGIN", "END");
    format!("{begin}\n{}\n{end}\n", lines.join("\n"))
}

/// The first byte encoded in a paper block: the format byte.
fn first_byte(block: &str) -> u8 {
    let line = paper_lines(block).remove(0).into_bytes();
    let value = |c: u8| {
        let alphabet = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        alphabet.iter().position(|&a| a == c).unwrap() as u8
    };
    // 5 bits per character: all of the first, and the top 3 of the second.
    value(line[0]) << 3 | value(line[1]) >> 2
}

/// `line` with the character at `at` (an index ignoring hyphens) replaced by
/// a different one.
fn misread(line: &str, at: usize) -> String {
    let mut chars: Vec<char> = line.chars().collect();
    let at = at + at / 4;
    chars[at] = if chars[at] == '4' { 'W' } else { '4' };
    chars.into_iter().collect()
}

#[test]
fn paper_round_trip() {
    let (alice, bob) = alice_and_bob("paper", "200kB");
    let bob_key = bob.receiving_key();

    let block = alice.encrypt(&["--paper"], b"hello on paper").ok().text();
    assert!(
        block.starts_with("--- BEGIN PAPER PADDY MESSAGE ---\n")
            && block.ends_with("--- END PAPER PADDY MESSAGE ---\n"),
        "{block}"
    );
    // The format byte and a 64-byte message, extended to 70 bytes: 7 lines of
    // 10, and 2 + ceil(7/16) = 3 lines of parity.
    let lines = paper_lines(&block);
    assert_eq!(lines.len(), 10);
    assert!(lines.iter().all(|line| line.len() == 24 + 5));

    // By line: lowercase; two wrong characters; en dashes and O for 0; three
    // dashes dropped; a character missing and spaces for dashes. Then two lines
    // swapped, one unreadable, one skipped, and a misspelt label.
    let mut copy: Vec<String> = lines
        .iter()
        .enumerate()
        .map(|(i, line)| match i % 4 {
            _ if i == 8 => (line[..7].to_string() + &line[8..]).replace('-', " "),
            0 => line.to_lowercase(),
            1 => misread(&misread(line, 3), 17),
            2 => line.replace('-', " \u{2013} ").replace('0', "O"),
            _ => line.replacen('-', "", 3),
        })
        .collect();
    copy.swap(7, 8);
    copy[6] = "????-????-????-????-????-????".into();
    copy.remove(9);
    let copy = format!("begin paper pady mesage\n\n{}\n", copy.join("\n\n"));
    let out = bob.decrypt(&[], copy.as_bytes()).ok().stdout();
    assert_eq!(out, b"hello on paper");
    assert_eq!(bob.offset("alice", "k1"), Some(1));
    assert!(bob_key.gone(0..1) && bob_key.whole_from(1));
    for text in [&block, &copy] {
        let err = bob.decrypt(&[], text.as_bytes()).refused();
        says(&err, "decrypted before");
    }

    // Both formats share a label. The block's first byte is 1 if unordered, 2
    // if sequential.
    let flags = ["--paper", "--sequential"];
    let seq = alice.encrypt(&flags, b"and in order").ok().text();
    assert!(
        seq.starts_with("--- BEGIN PAPER PADDY MESSAGE ---\n")
            && seq.ends_with("--- END PAPER PADDY MESSAGE ---\n"),
        "{seq}"
    );
    assert_eq!((first_byte(&block), first_byte(&seq)), (1, 2));
    // Also 64 bytes, without the offset: as many lines.
    assert_eq!(paper_lines(&seq).len(), 10);
    let out = bob.decrypt(&[], seq.as_bytes()).ok().stdout();
    assert_eq!(out, b"and in order");
    let err = bob.decrypt(SEQ, block.as_bytes()).code(1).stderr();
    says(&err, "unordered PAPER PADDY MESSAGE block");

    // Any length in either format: padding extends to fill the last line.
    for len in [0, 1, 40, 41, 44, 45, 104, 105, 500] {
        for flags in [&["--paper"][..], &["--paper", "--sequential"]] {
            let data: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let block = alice.encrypt(flags, &data).ok().text();
            let out = bob.decrypt(&[], block.as_bytes()).ok();
            assert_eq!(out.stdout(), data);
            assert_eq!(out.stderr(), "");
        }
    }
    assert_eq!(alice.offset("bob", "k1"), bob.offset("alice", "k1"));

    alice.encrypt(&["--paper", "--armor"], b"x").code(2);
}

#[test]
fn paper_messages_have_a_size_limit() {
    let (alice, bob) = alice_and_bob("paperlimit", "200kB");
    // A block holds 2380 bytes at most: the format byte and a 2379-byte
    // message, counting its overhead (24 bytes, 20 if sequential) and padding.
    // The default padding is to a multiple of 128 at this size, so 2304 is the
    // most: 2432 is over. With the format byte that takes 231 lines and 17 of
    // parity. Unpadded, a 2379-byte message takes 238.
    for (flags, most, lines) in [
        (&[][..], 2304 - 24, 231 + 17),
        (SEQ, 2304 - 20, 231 + 17),
        (&["--padding", "1"], 2379 - 24, 238 + 17),
        (&["--padding", "1", "--sequential"], 2379 - 20, 238 + 17),
        // 2368 is the last multiple of 64 within the limit.
        (&["--padding", "64"], 2368 - 24, 237 + 17),
    ] {
        let flags = [&["--paper"], flags].concat();
        let key = alice.sending_key();
        let offset = alice.offset("bob", "k1");
        let err = alice.encrypt(&flags, &vec![7; most + 1]).refused();
        says(&err, "too long for paper");
        assert_eq!(alice.offset("bob", "k1"), offset);
        assert!(key.intact());

        let block = alice.encrypt(&flags, &vec![7; most]).ok().text();
        assert_eq!(paper_lines(&block).len(), lines);
        let out = bob.decrypt(&[], block.as_bytes()).ok();
        assert_eq!(out.stdout(), vec![7; most]);
    }
}

#[test]
fn an_unreadable_paper_message_changes_nothing() {
    let (alice, bob) = alice_and_bob("paperunread", "200kB");
    let first = alice.send(SEQ, b"first");
    bob.decrypt(SEQ, &first).ok();
    let mut key = bob.receiving_key();
    let mut state = bob.keys_toml("alice");

    let data: Vec<u8> = (0..100).map(|i| b'a' + i % 26).collect();
    // 100 bytes of data pad to a 128-byte message in either format: 13 lines,
    // with the format byte. With `--padding 10` the message is 130 bytes (120
    // if sequential), which that byte takes to 14 lines (13). Each has 3 lines
    // of parity.
    for (format, needed) in [
        (&[][..], 13),
        (SEQ, 13),
        (&["--padding", "10"], 14),
        (&["--padding", "10", "--sequential"], 13),
    ] {
        let flags = [&["--paper"], format].concat();
        let block = alice.encrypt(&flags, &data).ok().text();
        let lines = paper_lines(&block);
        assert_eq!(lines.len(), needed + 3);
        // Four lines lost (one missing entirely), with only three to spare.
        let mut copy = lines.clone();
        copy[3] = "????-????-?".into();
        copy[8] = "A".repeat(40);
        copy[9] = copy[9][..20].to_string();
        copy.remove(11);
        let copy = paper_block(&block, &copy);
        let err = bob.decrypt(&[], copy.as_bytes()).refused();
        for expected in [
            &format!("only {} of the {} lines", needed - 1, needed + 3)[..],
            &format!("it takes {needed}"),
            "paper line 4 (input line 5): could not be read; 9 unknown characters; \
             3 groups instead of 6",
            "paper line 9 (input line 10): could not be read; 1 group instead of 6",
            "paper line 10 (input line 11): could not be read; 4 groups instead of 6",
            "paper line 12: not in the input",
        ] {
            assert!(err.contains(expected), "{expected}: {err}");
        }
        assert!(key.intact());
        assert_eq!(bob.keys_toml("alice"), state);

        // One more line is enough.
        let fixed = copy.replace(&"A".repeat(40), &lines[8]);
        let run = bob.decrypt(&[], fixed.as_bytes()).ok();
        assert_eq!(run.stdout(), data);
        key = bob.receiving_key();
        state = bob.keys_toml("alice");
    }

    for text in [
        "--- BEGIN PAPER PADDY MESSAGE ---\n",
        "--- BEGIN PAPER PADDY MESSAGE ---\nnothing to see\n",
        "no label\n",
    ] {
        bob.decrypt(&[], text.as_bytes()).refused();
    }
    assert!(key.intact());
    assert_eq!(bob.keys_toml("alice"), state);
}

/// A whole message tried where its MAC key is gone finishes an interrupted
/// destruction of its pad. A block with too few lines to read is never tried.
#[test]
fn part_of_a_paper_message_does_not_finish_destroying_its_pad() {
    let (alice, bob) = alice_and_bob("paperpart", "200kB");
    let bob_key = bob.receiving_key();
    let block = alice.encrypt(&["--paper"], b"all of it").ok().text();
    // As if interrupted after the MAC key was zeroed.
    bob_key.zero_mac_keys(&[0]);
    let interrupted = bob_key.read();

    let mut lines = paper_lines(&block);
    lines.truncate(6);
    let part = paper_block(&block, &lines);
    let err = bob.decrypt(&[], part.as_bytes()).refused();
    says(&err, "only 6 of the 10 lines");
    assert_eq!(bob_key.read(), interrupted);

    let err = bob.decrypt(&[], block.as_bytes()).refused();
    says(&err, "the pad at offset 0 is erased (all zeros)");
    assert!(bob_key.gone(0..1) && bob_key.whole_from(1));
}

/// A copy resolves to the one message that most of its lines agree on, and only
/// that message's tag is checked.
#[test]
fn paper_that_could_be_several_messages() {
    let (alice, bob) = alice_and_bob("papercandidates", "200kB");
    let bob_key = bob.receiving_key();
    let send = |data: &[u8]| alice.encrypt(&["--paper"], data).ok().text();
    let a = send(b"the first message");
    let b = send(b"the second message");
    let (from_a, from_b) = (paper_lines(&a), paper_lines(&b));

    // A line of another message reads cleanly but disagrees with the rest. With
    // two lines to spare it is outvoted, wherever it is.
    let mut refused = 0;
    for (i, line) in from_b.iter().enumerate() {
        let mut lines = from_a.clone();
        lines[i].clone_from(line);
        let mut lost = [(i + 3) % 10, (i + 9) % 10];
        lost.sort_unstable();
        lines.remove(lost[1]);
        let text = paper_block(&a, &lines);
        let run = bob.decrypt(&[], text.as_bytes()).ok();
        assert_eq!(run.stdout(), b"the first message", "line {i}");
        // Restore the pad, so that what follows is refused by its tag and not
        // for destroyed pad, and for the next iteration.
        bob_key.restore_all();

        // With one line to spare, only the tag could say which line is wrong,
        // and only one candidate is authenticated.
        lines.remove(lost[0]);
        let text = paper_block(&a, &lines);
        let run = bob.decrypt(&[], text.as_bytes());
        // (It is the true message if the decoder left out the wrong line.)
        if run.out.status.code() != Some(0) {
            // The candidate fails authentication, or before that on its format
            // byte or its offset: both are arbitrary without the true first
            // line. In each case the error suspects a misreading.
            let err = run.refused();
            assert!(
                err.contains("failed authentication")
                    || err.contains("doesn't state its format")
                    || err.contains("past the end of the key"),
                "line {i}: {err}"
            );
            assert!(
                err.contains("may also have been misread from the paper"),
                "line {i}: {err}"
            );
            refused += 1;
        }
        bob_key.restore_all();
    }
    assert!(refused >= 8, "{refused}");
    let _ = fs::remove_file(bob.dir.join("alice/keys.toml"));

    // A cleanly read block with lines to spare, encrypted with another key:
    // misreading isn't suspected.
    alice
        .generate(&["bob:other", "--size", "200kB", "--skip-tests"])
        .ok();
    let other = alice
        .run(&["encrypt", "bob:other", "--paper"], b"another key")
        .ok()
        .text();
    let err = bob.decrypt(&[], other.as_bytes()).code(1).stderr();
    says(&err, "failed authentication");
    says(
        &err,
        "probably read from the paper correctly (3 spare lines agree",
    );
    says(&err, "suspect the key, the offset or tampering");
    // Without spare lines, it is.
    let lines = &paper_lines(&other)[..7];
    let err = bob
        .decrypt(&[], paper_block(&other, lines).as_bytes())
        .code(1)
        .stderr();
    says(&err, "failed authentication");
    says(&err, "may also have been misread");
    says(&err, "paper line 8: not in the input");
    // With no lines to spare, the wrong `lines[3]` goes undetected. It holds
    // only padding, so the data would be right, but the tag still fails.
    let mut lines = from_a[..7].to_vec();
    lines[3].clone_from(&from_b[3]);
    let text = paper_block(&a, &lines);
    let err = bob.decrypt(&[], text.as_bytes()).refused();
    says(&err, "failed authentication");

    // A sequential block under the first line of an unordered one, which holds
    // the format byte and the offset: it is tried as an unordered message at
    // that offset, and isn't authentic.
    let seq = alice
        .encrypt(&["--paper", "--sequential"], b"no offset")
        .ok()
        .text();
    assert_eq!((first_byte(&a), first_byte(&seq)), (1, 2));
    let mut lines = paper_lines(&seq)[..7].to_vec();
    lines[0].clone_from(&from_a[0]);
    let text = paper_block(&seq, &lines);
    let err = bob.decrypt(&[], text.as_bytes()).refused();
    says(&err, "failed authentication");
    says(&err, "may also have been misread");
    assert!(bob_key.intact());
}

#[test]
fn paper_blocks_are_not_keys() {
    let (alice, bob) = alice_and_bob("paperkeys", "200kB");
    let block = alice.encrypt(&["--paper"], b"not a key").ok().text();
    let label = block.lines().next().unwrap();
    for text in [
        block.clone(),
        block.replace(label, "begin paper paddy mesage"),
        // Not skipped in favour of a later key block.
        format!("{block}\n--- BEGIN PADDY KEY ---\nAAAA\n--- END PADDY KEY ---\n"),
        // Nor read as part of a key block around it.
        format!("--- BEGIN PADDY KEY ---\nAAAA\n{block}--- END PADDY KEY ---\n"),
    ] {
        fs::write(bob.file("k2.txt"), text).unwrap();
        let import = bob.import("alice", "k2", "k2.txt", &["--armor", "--skip-tests"]);
        says(&import.code(1).stderr().to_lowercase(), "paper");
        assert!(!bob.dir.join("alice/recv/k2").exists());
        let files = files_in(bob.dir.join("alice/recv"));
        assert_eq!(files, 1, "a temp file was left behind");
    }
    bob.export("alice", "k1", "k1.txt", &["--armor", "--receiving"])
        .ok();
    let key = fs::read(bob.file("k1.txt")).unwrap();
    let err = bob.decrypt(&[], &key).code(1).stderr();
    says(&err, "not a message");
}
