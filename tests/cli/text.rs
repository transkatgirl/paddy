//! Messages as text (`--armor`), and their padding.

use super::paper::paper_lines;
use super::{SEQ, alice_and_bob, never_says, says};

/// How far into its input `decrypt` looks for a BEGIN line, in bytes.
const BLOCK_SEARCH_LEN: usize = 65536;

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_value(c: u8) -> u8 {
    BASE64.iter().position(|&b| b == c).unwrap() as u8
}

/// The first byte encoded in a base64 block: a message block's format byte.
fn first_byte(block: &str) -> u8 {
    let line = block.lines().nth(1).unwrap().as_bytes();
    base64_value(line[0]) << 2 | base64_value(line[1]) >> 4
}

/// `block` with its first encoded byte replaced by `byte`.
fn with_first_byte(block: &str, byte: u8) -> String {
    let line = block.lines().nth(1).unwrap();
    // The first character is the byte's high six bits. The second is its low
    // two, then the high four of the next byte.
    let rest = base64_value(line.as_bytes()[1]) & 0x0F;
    let start = [byte >> 2, (byte & 3) << 4 | rest].map(|v| BASE64[usize::from(v)] as char);
    let changed = format!("{}{}", String::from_iter(start), &line[2..]);
    block.replacen(line, &changed, 1)
}

#[test]
fn armor_round_trips() {
    let (alice, bob) = alice_and_bob("armor", "200kB");

    let armored = alice.encrypt(&["--armor"], b"armored hello").ok().text();
    assert!(
        armored.starts_with("--- BEGIN PADDY MESSAGE ---\n"),
        "{armored}"
    );
    assert!(
        armored.ends_with("--- END PADDY MESSAGE ---\n"),
        "{armored}"
    );
    // `decrypt` finds a block by itself, whatever text surrounds it.
    let email = format!("Hi Bob,\n\n{armored}\nAlice\n");
    let out = bob.decrypt(&[], email.as_bytes()).ok().stdout();
    assert_eq!(out, b"armored hello");
    let err = bob.decrypt(&["--armor"], email.as_bytes()).code(2).stderr();
    says(&err, "--armor");

    // Both formats share a label. The block's first byte is 1 if unordered, 2
    // if sequential.
    let seq = alice
        .encrypt(&["--armor", "--sequential"], b"seq")
        .ok()
        .text();
    assert!(seq.starts_with("--- BEGIN PADDY MESSAGE ---\n"), "{seq}");
    assert!(seq.ends_with("--- END PADDY MESSAGE ---\n"), "{seq}");
    assert_eq!((first_byte(&armored), first_byte(&seq)), (1, 2));
    let out = bob
        .decrypt(&["--offset", "1024"], seq.as_bytes())
        .ok()
        .stdout();
    assert_eq!(out, b"seq");

    let err = bob.decrypt(SEQ, armored.as_bytes()).code(1).stderr();
    says(&err, "unordered PADDY MESSAGE block");
}

/// A block's first byte (1 unordered, 2 sequential) is the format byte of the
/// header that the tag covers, so a block changed to state the other format
/// isn't authentic.
#[test]
fn a_block_says_which_format_its_message_has() {
    let (alice, bob) = alice_and_bob("blockformat", "200kB");
    let one = alice.encrypt(&["--armor"], b"one").ok().text();
    let two = alice
        .encrypt(&["--armor", "--sequential"], b"two")
        .ok()
        .text();
    // Nothing else in a block tells the formats apart: either message is 64
    // bytes, and 66 as text with its format byte, which is 88 characters.
    for (block, format) in [(&one, 1), (&two, 2)] {
        let lines: Vec<&str> = block.lines().collect();
        assert_eq!(lines.len(), 4, "{block}");
        assert_eq!(lines[0], "--- BEGIN PADDY MESSAGE ---");
        assert_eq!(lines[3], "--- END PADDY MESSAGE ---");
        assert_eq!(lines[1].len() + lines[2].len(), 88, "{block}");
        assert_eq!(first_byte(block), format);
        assert_eq!(with_first_byte(block, format), **block);
    }

    let key = bob.receiving_key();
    let state = bob.keys_toml("alice");
    // Marked sequential, the unordered message is tried at the stored offset,
    // 0, which is where it is. It still fails: its offset is read as
    // ciphertext, and its tag covers the other format.
    let err = bob
        .decrypt(&[], with_first_byte(&one, 2).as_bytes())
        .refused();
    says(&err, "failed authentication");
    says(&err, "tried at offset 0, where the next sequential message");
    // Marked unordered, the sequential message is tried at whatever cell its
    // first four bytes of ciphertext name.
    for flags in [&[][..], &["--full-scan"]] {
        bob.decrypt(flags, with_first_byte(&two, 1).as_bytes())
            .refused();
    }
    for byte in [0, 3, 4, b'1', 0xFF] {
        for flags in [&[][..], SEQ, &["--full-scan"]] {
            let unknown = with_first_byte(&one, byte);
            let err = bob.decrypt(flags, unknown.as_bytes()).refused();
            says(&err, "message doesn't state its format");
            says(&err, &format!("its first byte is {byte}, not"));
        }
    }
    let empty = "--- BEGIN PADDY MESSAGE ---\n--- END PADDY MESSAGE ---\n";
    let err = bob.decrypt(&[], empty.as_bytes()).refused();
    says(&err, "the block is empty");
    assert!(key.intact());
    assert_eq!(bob.keys_toml("alice"), state);

    // As sent, both decrypt with no format flag: the block states it.
    for (block, data) in [(&one, b"one"), (&two, b"two")] {
        let out = bob.decrypt(&[], block.as_bytes()).ok().quiet();
        assert_eq!(out.stdout(), data);
    }
    assert_eq!(bob.offset("alice", "k1"), Some(2));
}

/// A block that fails its checksum is refused for that before the key is read,
/// not for failing authentication.
#[test]
fn a_message_block_has_a_checksum_if_it_is_asked_for() {
    let (alice, bob) = alice_and_bob("msgchecksum", "200kB");
    let key = bob.receiving_key();
    let stated = |block: &str| {
        block
            .lines()
            .filter(|l| l.starts_with("--- CHECKSUM "))
            .count()
    };

    let block = alice.encrypt(&["--armor"], b"plain").ok().text();
    assert_eq!(stated(&block), 0, "{block}");
    let out = bob.decrypt(&[], block.as_bytes()).ok().quiet();
    assert_eq!(out.stdout(), b"plain");

    for format in [&[][..], SEQ] {
        let flags = [&["--armor", "--checksum"], format].concat();
        let block = alice.encrypt(&flags, b"checked").ok().text();
        let lines: Vec<&str> = block.lines().collect();
        // BEGIN, the message's two lines, the checksum, END.
        assert_eq!(lines.len(), 1 + 2 + 2, "{block}");
        assert!(lines[3].starts_with("--- CHECKSUM "), "{block}");
        // The message itself is encoded the same: 88 characters, no `=`.
        never_says(&block, "=");
        assert_eq!(lines[1].len() + lines[2].len(), 88, "{block}");

        // One wrong character: the checksum refuses it before the tag is tried,
        // and nothing changes.
        let key = bob.receiving_key();
        let offset = bob.offset("alice", "k1");
        let was = &lines[1][10..11];
        let other = if was == "A" { "B" } else { "A" };
        let wrong = format!("{}{other}{}", &lines[1][..10], &lines[1][11..]);
        let damaged = block.replacen(lines[1], &wrong, 1);
        let err = bob.decrypt(&[], damaged.as_bytes()).refused();
        says(&err, "block doesn't match its checksum line");
        never_says(&err, "failed authentication");
        assert!(key.intact());
        assert_eq!(bob.offset("alice", "k1"), offset);
        let unchecked = damaged.replace(&format!("{}\n", lines[3]), "");
        let err = bob.decrypt(&[], unchecked.as_bytes()).refused();
        says(&err, "failed authentication");
        never_says(&err, "checksum");
        assert!(key.intact());

        let out = bob.decrypt(&[], block.as_bytes()).ok().quiet();
        assert_eq!(out.stdout(), b"checked");
    }
    assert!(!key.intact());

    // `--checksum` requires `--armor`, and conflicts with `--paper`, which has
    // parity of its own.
    let offset = alice.offset("bob", "k1");
    let err = alice.encrypt(&["--checksum"], b"hi").code(2).stderr();
    says(&err, "--armor");
    let on_paper = ["--checksum", "--paper"];
    let err = alice.encrypt(&on_paper, b"hi").code(2).stderr();
    says(&err, "'--checksum' cannot be used with '--paper'");
    // `--no-checksum` is for key blocks: a message block has none by default.
    let none = ["--armor", "--no-checksum"];
    alice.encrypt(&none, b"hi").code(2);
    assert_eq!(alice.offset("bob", "k1"), offset, "no pad was used");
}

#[test]
fn a_block_is_known_by_its_begin_line() {
    let (alice, bob) = alice_and_bob("blocks", "200kB");
    let texts = [
        (&["--armor"][..], "--- BEGIN PADDY MESSAGE ---"),
        (&["--armor", "--sequential"], "--- BEGIN PADDY MESSAGE ---"),
        (&["--paper"], "--- BEGIN PAPER PADDY MESSAGE ---"),
        (
            &["--paper", "--sequential"],
            "--- BEGIN PAPER PADDY MESSAGE ---",
        ),
    ];
    for (flags, begin) in texts {
        let text = alice.encrypt(flags, b"hello").ok().text();
        assert_eq!(text.lines().next(), Some(begin), "{text}");
        // The most bytes that can precede the line with all of it, newline
        // included, inside the search window.
        let room = BLOCK_SEARCH_LEN - (begin.len() + 1);
        let after = |before: usize| format!("{}\n{text}", "x".repeat(before - 1));

        // Any further in, the line isn't found: the input is taken for an
        // unarmored message and refused, and nothing changes.
        let key = bob.receiving_key();
        let state = bob.keys_toml("alice");
        for before in [room + 1, room + begin.len(), BLOCK_SEARCH_LEN, 100_000] {
            let err = bob.decrypt(&[], after(before).as_bytes()).refused();
            says(
                &err,
                "The input is text with no `--- BEGIN PADDY ... ---` line",
            );
            says(&err, "in its first 65536 bytes");
        }
        assert!(key.intact(), "{flags:?}");
        assert_eq!(bob.keys_toml("alice"), state, "{flags:?}");

        // Found at the last position that fits, with CRLF line endings, and
        // after bytes that aren't text.
        let noise = [&[0xFF, 0x00, b'\n'][..], &[0x80; 500], b"\n"].concat();
        let inputs = [
            after(room).into_bytes(),
            format!("Hi Bob,\r\n\r\n{}\r\nAlice\r\n", text.replace('\n', "\r\n")).into_bytes(),
            [&noise[..], text.as_bytes()].concat(),
            text.clone().into_bytes(),
        ];
        for input in inputs {
            let out = bob.decrypt(&[], &input).ok().quiet().stdout();
            assert_eq!(out, b"hello", "{flags:?}");
            // Restore the pad and the record: a message decrypts only once.
            key.restore_all();
            bob.set_keys_toml("alice", &state);
        }
        // Decrypted for good, so that the next message is the one Bob expects.
        bob.decrypt(&[], text.as_bytes()).ok();
    }
}

/// Such input is parsed as an unarmored message, its first characters as an
/// offset or as ciphertext. Whatever error that leads to must carry the hint.
#[test]
fn text_without_a_begin_line_is_said_to_be_text() {
    let (alice, bob) = alice_and_bob("unlabelled", "200kB");
    let hint = "The input is text with no `--- BEGIN PADDY ... ---` line in its first 65536 \
                bytes, so it was read as a binary message";

    let texts = [
        (&["--armor"][..], &[][..]),
        (&["--armor", "--sequential"], SEQ),
        (&["--paper"], &[]),
    ];
    for (flags, reading) in texts {
        let text = alice.encrypt(flags, b"hello").ok().text();
        let key = bob.receiving_key();
        let begin = text.lines().next().unwrap();
        let cut = text.replacen(&format!("{begin}\n"), "", 1);
        let mangled = text.replacen(begin, "--- BEGINNING ---", 1);
        for input in [cut, mangled] {
            for full_scan in [&[][..], &["--full-scan"]] {
                let err = bob
                    .decrypt(&[reading, full_scan].concat(), input.as_bytes())
                    .refused();
                says(&err, hint);
            }
        }
        assert!(key.intact(), "{begin}");
        let out = bob.decrypt(&[], text.as_bytes()).ok().stdout();
        assert_eq!(out, b"hello", "{begin}");
    }

    // No hint for input that isn't text, or where a block was found: these fail
    // as they otherwise would.
    let sent = alice.send(&[], b"hello");
    let mut tampered = sent.clone();
    tampered[10] ^= 1;
    for input in [&tampered[..], b"", b" \n", &[0; 100], b"caf\xE9 au lait"] {
        let err = bob.decrypt(&[], input).refused();
        never_says(&err, "The input is text");
    }
    let armored = alice.encrypt(&["--armor"], b"hello").ok().text();
    let line = armored.lines().nth(1).unwrap();
    let other = if &line[10..11] == "A" { "B" } else { "A" };
    let wrong = format!("{}{other}{}", &line[..10], &line[11..]);
    let damaged = armored.replacen(line, &wrong, 1);
    let err = bob.decrypt(&[], damaged.as_bytes()).refused();
    says(&err, "failed authentication");
    never_says(&err, "The input is text");
    let out = bob.decrypt(&[], &sent).ok().quiet().stdout();
    assert_eq!(out, b"hello");
}

/// Checks that `encrypt`'s flags reach the padding and encoding rules, which
/// have unit tests of their own.
#[test]
fn messages_are_padded_and_encoded_as_asked() {
    let (alice, bob) = alice_and_bob("padding", "200kB");
    // Sends `len` bytes of data with `flags`, checks that Bob decrypts it with
    // nothing on stderr, and returns the message.
    let send = |flags: &[&str], len: usize| {
        let data: Vec<u8> = (0..len).map(|i| i as u8).collect();
        let enc = alice.send(flags, &data);
        let reading: &[&str] = match flags {
            ["--sequential", ..] => SEQ,
            _ => &[],
        };
        let run = bob.decrypt(reading, &enc).ok();
        assert_eq!(run.stdout(), data, "{flags:?}, {len} bytes");
        assert_eq!(run.stderr(), "", "{flags:?}, {len} bytes");
        enc
    };

    // A message is its data and 24 bytes more, or 20 without an offset.
    for (format, fixed) in [(&[][..], 24), (SEQ, 20)] {
        // The default rule: a multiple of 64 bytes, and of 128 from 2048.
        assert_eq!(send(format, 2).len(), 64, "{format:?}");
        assert_eq!(send(format, 2049 - fixed).len(), 2176, "{format:?}");
        // `--padding` sets the block size instead: 1 is no padding.
        let block = |size| [format, &["--padding", size]].concat();
        assert_eq!(send(&block("1"), 100).len(), 100 + fixed, "{format:?}");
        assert_eq!(send(&block("512"), 513 - fixed).len(), 1024, "{format:?}");
    }
    // As text, the padding is extended to whole base64 groups (no `=`), or to
    // whole lines on paper.
    let text = String::from_utf8(send(&["--armor"], 2)).unwrap();
    never_says(&text, "=");
    let block = String::from_utf8(send(&["--paper", "--padding", "64"], 2)).unwrap();
    let lines = paper_lines(&block);
    assert_eq!(lines.len(), 7 + 3, "{block}");
    assert!(lines.iter().all(|line| line.len() == 24 + 5), "{block}");

    let err = alice.encrypt(&["--padding", "0"], b"hi").code(2).stderr();
    says(&err, "greater than zero");
    // 1 MB of padding is more than the key has left: refused, with no pad used.
    let key = alice.sending_key();
    let offset = alice.offset("bob", "k1");
    let err = alice.encrypt(&["--padding", "1MB"], b"hi").refused();
    says(&err, "left at offset");
    assert_eq!(alice.offset("bob", "k1"), offset);
    assert!(key.intact());
}
