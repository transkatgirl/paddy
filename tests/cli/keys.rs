//! Keys: generating, importing, exporting, renaming and deleting them, the
//! randomness tests, and cleanup after interrupted runs.

use super::{KeyFile, Person, Run, alice_and_bob, alone, files_in, me_with_bob, never_says, says};
use std::fs;

/// Without `--sending` or `--receiving`, a key is generated or exported as a
/// sending key and imported as a receiving key.
#[test]
fn keys_are_of_the_kind_that_is_asked_for() {
    let me = me_with_bob("kinds");
    let stored = |kind: &str, key: &str| fs::read(me.dir.join("bob").join(kind).join(key)).unwrap();

    for (key, kind) in [
        ("bob:k", &[][..]),
        ("bob:s", &["--sending"]),
        ("bob:k", &["--receiving"]),
    ] {
        let size = [key, "--size", "2kB", "--skip-tests"];
        me.generate(&[&size, kind].concat()).ok();
    }
    let (sending, receiving) = (stored("send", "k"), stored("recv", "k"));
    assert_ne!(sending, receiving);
    assert_eq!(stored("send", "s").len(), 2000);

    for (file, kind, key) in [
        ("default.pad", &[][..], &sending),
        ("sending.pad", &["--sending"], &sending),
        ("receiving.pad", &["--receiving"], &receiving),
    ] {
        me.export("bob", "k", file, kind).ok();
        assert_eq!(&fs::read(me.file(file)).unwrap(), key, "{file}");
    }

    for (key, kind, dir) in [
        ("d", &[][..], "recv"),
        ("r", &["--receiving"], "recv"),
        ("t", &["--sending"], "send"),
    ] {
        let flags = [kind, &["--skip-tests"]].concat();
        me.import("bob", key, "default.pad", &flags).ok();
        assert_eq!(stored(dir, key), sending, "{key}");
        assert_eq!(me.offset("bob", key), Some(0), "{key}");
    }

    let both = ["--sending", "--receiving", "--skip-tests"];
    me.import("bob", "x", "default.pad", &both).code(2);
    assert_eq!(me.stored("bob"), 6);

    // An export-only key has no kind: either flag is refused, with no key made.
    for flag in ["--sending", "--receiving"] {
        let only = ["only.pad", "--size", "2kB", "--skip-tests", flag];
        let err = me.generate(&only).refused();
        says(&err, &format!("{flag} is for a stored key"));
        never_says(&err, "generating");
        assert!(!me.file("only.pad").exists(), "{flag}");
    }
    me.generate(&["only.pad", "--size", "2kB", "--skip-tests"])
        .ok();
    assert_eq!(fs::read(me.file("only.pad")).unwrap().len(), 2000);
}

#[test]
fn key_armor_round_trip() {
    let (alice, bob) = alice_and_bob("keyarmor", "100kB");
    alice
        .generate(&[
            "bob:k2",
            "k2.txt",
            "--size",
            "100kB",
            "--armor",
            "--skip-tests",
        ])
        .ok();
    let text = fs::read_to_string(alice.file("k2.txt")).unwrap();
    assert!(text.starts_with("--- BEGIN PADDY KEY ---\n"));
    fs::copy(alice.file("k2.txt"), bob.file("k2.txt")).unwrap();
    let as_text = ["--armor", "--skip-tests"];
    bob.import("alice", "k2", "k2.txt", &as_text).ok();
    assert_eq!(
        fs::read(bob.dir.join("alice/recv/k2")).unwrap(),
        fs::read(alice.dir.join("bob/send/k2")).unwrap()
    );

    bob.export("alice", "k2", "again.txt", &["--armor", "--receiving"])
        .ok();
    assert_eq!(fs::read_to_string(bob.file("again.txt")).unwrap(), text);
    // Export refuses to overwrite.
    bob.export("alice", "k2", "again.txt", &["--receiving"])
        .code(1);
    // A raw key isn't the PADDY KEY block that `--armor` expects.
    bob.import("alice", "k3", "../../alice/files/k1.pad", &as_text)
        .code(1);
    // A block without `--armor` is refused before the randomness tests,
    // whatever the other flags: its text would be taken for the pad.
    let as_it_is: [&[&str]; 3] = [&[], &["--skip-tests"], &["--skip-tests", "--sending"]];
    for flags in as_it_is {
        let err = bob.import("alice", "k3", "k2.txt", flags).refused();
        says(
            &err,
            "k2.txt is a PADDY KEY block (it begins on line 1), not a raw key",
        );
        says(&err, "give --armor to import the key in the block");
        never_says(&err, "randomness tests");
    }
    assert_eq!(bob.stored("alice"), 2, "only k1 and k2");
    assert_eq!(bob.offset("alice", "k3"), None);

    // Export-only with `--armor`: the raw key that the block is made from isn't
    // left beside it.
    let only = ["only.txt", "--size", "10kB", "--armor", "--skip-tests"];
    alice.generate(&only).ok();
    let text = fs::read_to_string(alice.file("only.txt")).unwrap();
    assert!(text.starts_with("--- BEGIN PADDY KEY ---\n"));
    assert!(text.ends_with("--- END PADDY KEY ---\n"));
    let hidden = fs::read_dir(&alice.work)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .find(|name| name.starts_with('.'));
    assert_eq!(hidden, None);
}

#[test]
fn a_key_that_was_miscopied_as_text_is_not_imported() {
    let (alice, bob) = alice_and_bob("keychecksum", "8kB");
    alice
        .export("bob", "k1", "k1.txt", &["--armor"])
        .ok()
        .quiet();
    let block = fs::read_to_string(alice.file("k1.txt")).unwrap();
    let lines: Vec<&str> = block.lines().collect();
    // 8000 bytes at 48 to a base64 line: 167 lines, then the checksum line.
    assert_eq!(lines.len(), 1 + 167 + 2, "{block}");
    let checksum = lines[168];
    assert!(checksum.starts_with("--- CHECKSUM ") && checksum.len() == 25);
    assert_eq!(lines[169], "--- END PADDY KEY ---");

    let import = |name: &str, block: &str| {
        fs::write(bob.file("copy.txt"), block).unwrap();
        bob.import("alice", name, "copy.txt", &["--armor"])
    };
    let stored = |name: &str| fs::read(bob.dir.join("alice/recv").join(name)).unwrap();
    let said = import("k2", &block).ok().stderr();
    never_says(&said, "checksum");
    assert_eq!(stored("k2"), alice.sending_key().read());

    // A wrong character at key byte 111: encryption pad, not a MAC key.
    let was = &lines[3][20..21];
    let wrong = format!(
        "{}{}{}",
        &lines[3][..20],
        if was == "A" { "B" } else { "A" },
        &lines[3][21..]
    );
    let wrong = block.replacen(lines[3], &wrong, 1);
    let no_match = "the PADDY KEY block doesn't match its checksum line";
    let copies = [
        ("a wrong character", wrong.clone()),
        (
            "a lost line",
            block.replacen(&format!("{}\n", lines[9]), "", 1),
        ),
        (
            "a line twice",
            block.replacen(lines[9], &format!("{0}\n{0}", lines[9]), 1),
        ),
    ];
    for (what, copy) in &copies {
        let err = import("k3", copy).refused();
        says(&err, "could not decode");
        says(&err, no_match);
        assert_eq!(bob.stored("alice"), 2, "{what}");
        // The error must not quote the checksum: it says something of the key.
        never_says(&err, &checksum[13..21]);
    }
    // The checksum line itself, miscopied and then malformed.
    let other = if &checksum[13..14] == "0" { "1" } else { "0" };
    let miscopied = format!("--- CHECKSUM {other}{}", &checksum[14..]);
    let err = import("k3", &block.replace(checksum, &miscopied)).refused();
    says(&err, no_match);
    let err = import("k3", &block.replace(checksum, "--- CHECKSUM 12345 ---")).refused();
    says(
        &err,
        "line 169: \"--- CHECKSUM 12345 ---\" is not a checksum line",
    );
    assert_eq!(bob.stored("alice"), 2);
    assert_eq!(bob.offset("alice", "k3"), None);

    // Without a checksum line a block is imported unchecked, and the import
    // says so: the damaged copy too, which nothing then catches.
    let unchecked = format!("{checksum}\n");
    for (name, copy, right) in [("k3", &block, true), ("k4", &wrong, false)] {
        let said = import(name, &copy.replace(&unchecked, ""))
            .ok()
            .quiet()
            .stderr();
        says(&said, "copy.txt has no checksum line");
        assert_eq!(stored(name) == alice.sending_key().read(), right, "{name}");
    }
    // A raw key gets no such notice.
    let said = bob
        .import("alice", "k5", "../../alice/files/k1.pad", &[])
        .ok();
    never_says(&said.stderr(), "checksum");

    // The damaged k4 still authenticates the message, and decrypts it wrongly.
    let message = [b'x'; 900];
    let sent = alice.send(&[], &message);
    let out = bob.run(&["decrypt", "alice:k2"], &sent).ok().stdout();
    assert_eq!(out, message);
    let out = bob.run(&["decrypt", "alice:k4"], &sent).ok().stdout();
    assert_eq!(out.len(), message.len());
    assert_ne!(out, message);
}

#[test]
fn a_key_block_has_a_checksum_unless_it_is_asked_not_to() {
    let me = me_with_bob("keyflags");
    let text = |file: &str| fs::read_to_string(me.file(file)).unwrap();
    let stated = |block: &str| {
        block
            .lines()
            .filter(|l| l.starts_with("--- CHECKSUM "))
            .count()
    };
    me.generate(&["bob:k", "--size", "2kB", "--skip-tests"])
        .ok();

    for (file, flags, lines) in [
        ("default.txt", &["--armor"][..], 1),
        ("none.txt", &["--armor", "--no-checksum"], 0),
    ] {
        me.export("bob", "k", file, flags).ok().quiet();
        assert_eq!(stated(&text(file)), lines, "{file}");
        // Likewise from `generate`, stored and exported or export-only.
        for target in [&["bob:g"][..], &[]] {
            let made = format!("generated-{}-{file}", target.len());
            let size = [made.as_str(), "--size", "2kB", "--skip-tests"];
            me.generate(&[target, &size, flags].concat()).ok();
            assert_eq!(stated(&text(&made)), lines, "{made}");
            me.run(&["keys", "bob", "delete", "g", "--yes"], b"");
        }
    }
    // The blocks differ only in the checksum line, the last before END.
    let default = text("default.txt");
    let line = default.lines().rev().nth(1).unwrap();
    assert!(line.starts_with("--- CHECKSUM "), "{default}");
    assert_eq!(default.replace(&format!("{line}\n"), ""), text("none.txt"));
    for (key, file) in [("d", "default.txt"), ("n", "none.txt")] {
        me.import("bob", key, file, &["--armor", "--skip-tests"])
            .ok();
        let read = fs::read(me.dir.join("bob/recv").join(key)).unwrap();
        assert_eq!(read, fs::read(me.dir.join("bob/send/k")).unwrap(), "{file}");
    }

    // `--no-checksum` requires `--armor`.
    let flag = "--no-checksum";
    let err = me.export("bob", "k", "raw.pad", &[flag]).code(2).stderr();
    says(&err, "--armor");
    let raw = ["raw.pad", "--size", "2kB", "--skip-tests", flag];
    says(&me.generate(&raw).code(2).stderr(), "--armor");
    // `--armor` without an export path is refused before anything is generated:
    // a stored key is always raw.
    for flags in [&["--armor"][..], &["--armor", "--no-checksum"]] {
        let stored = ["bob:s", "--size", "2kB", "--skip-tests"];
        let err = me.generate(&[&stored[..], flags].concat()).refused();
        says(
            &err,
            "--armor is for the copy that is written to EXPORT_PATH: give one after bob:s",
        );
        never_says(&err, "generating");
        assert!(!me.dir.join("bob/send/s").exists(), "{flags:?}");
    }
    // Key blocks have no `--checksum` flag: that is `encrypt`'s.
    let asked = ["--armor", "--checksum"];
    me.export("bob", "k", "asked.txt", &asked).code(2);
    let asked = [
        "asked.txt",
        "--size",
        "2kB",
        "--skip-tests",
        "--armor",
        "--checksum",
    ];
    me.generate(&asked).code(2);
    assert!(!me.file("raw.pad").exists() && !me.file("asked.txt").exists());
}

#[test]
fn exporting_a_used_key_says_what_is_gone_from_it() {
    let (alice, bob) = alice_and_bob("usedexport", "100kB");
    let export = |who: &Person, contact: &str, flags: &[&str], to: &str| {
        who.export(contact, "k1", to, flags).ok().stderr()
    };

    let err = export(&alice, "bob", &[], "unused.pad");
    says(&err, "exported sending key k1");
    never_says(&err, "warning:");

    // One cell, then four: 3000 bytes of data pad to a 3072-byte message, whose
    // body needs four cells of 992 encryption bytes.
    let first = alice.send(&[], b"one");
    alice.encrypt(&[], &[7; 3000]).ok();
    let copies: [(&[&str], &str); 2] = [(&[], "used.pad"), (&["--armor"], "used.txt")];
    for (flags, to) in copies {
        let err = export(&alice, "bob", flags, to);
        says(&err, "exported sending key k1");
        says(
            &err,
            "warning: 5 cells of this key (5.12 kB) have been erased after use",
        );
        says(&err, "--skip-tests");
    }
    let copy = KeyFile::at(alice.file("used.pad"));
    assert_eq!(copy.read(), alice.sending_key().read());
    assert!(copy.gone(0..5) && !copy.gone(5..6));

    // As the warning says, `keys import` discards a key with zeroed cells
    // unless the tests are skipped.
    let used = copy.path.to_str().unwrap();
    let err = bob.import("alice", "k2", used, &[]).code(1).stderr();
    says(&err, "key discarded");
    bob.import("alice", "k2", used, &["--skip-tests"]).ok();

    bob.decrypt(&[], &first).ok();
    let err = export(&bob, "alice", &["--receiving"], "received.pad");
    says(
        &err,
        "warning: 1 cell of this key (1.02 kB) has been erased after use, and is zeros",
    );
}

#[test]
fn poor_randomness_is_refused() {
    let me = me_with_bob("quality");
    let zeros = vec![0u8; 200_000];
    fs::write(me.file("zeros.bin"), &zeros).unwrap();
    // Zeros fail the sampled tests and the whole-key scan. The error then gives
    // only the scan's false positive rate.
    let discarded = "key discarded: it failed the randomness tests (false positive rate: ";
    let of_the_scan = "at most 1 in 500,000,000 truly random keys fail the whole-key scan). ";
    let of_the_tests = "about 1 in 5,000 truly random keys fail one of the sampled tests). ";
    let refused = |run: Run| {
        let err = run.code(1).stderr();
        says(&err, "FAILED  Monobit Frequency");
        says(&err, "lowest p = 0.00e0\n");
        let run = "identical bytes in a row at offset 0 (0 B); a random key of this size has \
                   fewer than 7\n";
        says(&err, run);
        says(&err, &[discarded, of_the_scan].concat());
        never_says(&err, "sampled tests");
        says(&err, "--skip-tests adds a key without testing it");
    };

    refused(me.import("bob", "z", "zeros.bin", &[]));
    assert_eq!(me.stored("bob"), 0, "a key or a temp file was left behind");

    // A 32-bit LFSR's output fails only a sampled test, so the error gives the
    // sampled tests' rate instead.
    let mut state = 0xACE1_u32;
    let mut bit = || {
        let bit = ((state >> 31) ^ (state >> 21) ^ (state >> 1) ^ state) & 1;
        state = (state << 1) | bit;
        bit as u8
    };
    let register: Vec<u8> = (0..200_000)
        .map(|_| (0..8).fold(0, |byte, _| (byte << 1) | bit()))
        .collect();
    fs::write(me.file("register.bin"), register).unwrap();
    let err = me.import("bob", "r", "register.bin", &[]).code(1).stderr();
    says(&err, "FAILED  Linear Complexity");
    says(&err, "longest run of identical bytes 3\nerror");
    says(&err, &[discarded, of_the_tests].concat());
    never_says(&err, "whole-key scan)");
    assert!(!me.dir.join("bob/recv/r").exists());

    // 13 blocks: 12 whole ones of 16384 bytes, and the last 3392 bytes.
    let mut good = vec![0u8; 200_000];
    getrandom::fill(&mut good).unwrap();
    fs::write(me.file("good.bin"), &good).unwrap();
    let err = me.import("bob", "good", "good.bin", &[]).ok().stderr();
    says(&err, "whole-key scan: 13 blocks");
    says(&err, "no problems found");
    assert_eq!(fs::read(me.dir.join("bob/recv/good")).unwrap(), good);

    let untested = ["--sending", "--skip-tests"];
    let err = me.import("bob", "z", "zeros.bin", &untested).ok().stderr();
    says(&err, "randomness tests skipped");
    never_says(&err, "running randomness tests");
    assert_eq!(fs::read(me.dir.join("bob/send/z")).unwrap(), zeros);
    // It still can't encrypt: all-zero MAC bytes are refused as destroyed pad.
    let err = me.run(&["encrypt", "bob:z"], b"in the clear?").refused();
    says(&err, "all zeros");

    if cfg!(unix) {
        let from_zeros = ["bob:g", "--entropy-file", "/dev/zero", "--size", "200kB"];
        let generate = [&["generate"], &from_zeros[..]].concat();
        refused(me.run(&generate, b""));
        assert!(!me.dir.join("bob/send/g").exists());
        let err = me.run(&[&generate[..], &["--skip-tests"]].concat(), b"");
        let err = err.ok().stderr();
        says(&err, "randomness tests skipped");
        assert_eq!(fs::read(me.dir.join("bob/send/g")).unwrap(), zeros);
        let files = files_in(me.dir.join("bob/send"));
        assert_eq!(files, 2, "a temp file was left behind");
    }
}

#[test]
fn keys_are_only_generated_from_devices() {
    let me = me_with_bob("entropy");
    let mut good = vec![0u8; 150_000];
    getrandom::fill(&mut good).unwrap();
    fs::write(me.file("good.bin"), &good).unwrap();
    let generate = |key: &str, flags: &[&str], stdin: &[u8]| {
        me.run(&[&["generate", key, "--skip-tests"], flags].concat(), stdin)
    };

    // A regular file is refused, however random, with or without `--size`.
    for size in [&[][..], &["--size", "100kB"]] {
        let flags = [&["--entropy-file", "good.bin"], size].concat();
        for key in ["bob:g", "g.pad"] {
            let err = generate(key, &flags, b"").code(1).stderr();
            says(&err, "good.bin is a regular file");
            says(&err, "the same pad");
        }
    }
    generate("bob:g", &["--entropy-file", "."], b"").code(1);
    let missing = ["--entropy-file", "/nonexistent/entropy/source"];
    let err = generate("bob:g", &missing, b"").code(1).stderr();
    says(&err, "could not open entropy source");
    assert!(!me.dir.join("bob/send/g").exists() && !me.file("g.pad").exists());
    let files = files_in(me.dir.join("bob/send"));
    assert_eq!(files, 0, "a temp file was left behind");

    if cfg!(unix) {
        // A pipe is accepted: it can't be read twice. Without `--size`, the key
        // ends where the pipe does.
        let pipe = ["--entropy-file", "/dev/stdin"];
        let err = generate("bob:g", &pipe, &good).ok().stderr();
        says(&err, "entropy source ended");
        assert_eq!(fs::read(me.dir.join("bob/send/g")).unwrap(), good);
        let sized = |size| [&pipe[..], &["--size", size]].concat();
        generate("bob:h", &sized("100kB"), &good).ok();
        assert_eq!(
            fs::read(me.dir.join("bob/send/h")).unwrap(),
            good[..100_000]
        );
        let err = generate("bob:i", &sized("200kB"), &good).code(1).stderr();
        says(&err, "ran out");
        // 1000 bytes is less than one cell.
        let err = generate("bob:i", &pipe, &good[..1000]).code(1).stderr();
        says(&err, "ended too soon");
        says(&err, "a key of 1000 bytes is too small");
        assert!(!me.dir.join("bob/send/i").exists());
        let files = files_in(me.dir.join("bob/send"));
        assert_eq!(files, 2, "a temp file was left behind");
    }
}

#[test]
fn an_export_that_cannot_be_written_fails_before_the_key_is_made() {
    let me = me_with_bob("export-first");
    let send = me.dir.join("bob/send");
    fs::write(me.file("taken.pad"), b"taken").unwrap();

    for export in ["missing/k1.pad", "taken.pad"] {
        for target in [&["bob:k1", export][..], &[export]] {
            let args = [target, &["--size", "100kB", "--skip-tests"]].concat();
            let err = me.generate(&args).code(1).stderr();
            assert!(!err.contains("generating"), "{target:?}: {err}");
        }
    }
    assert_eq!(fs::read(me.file("taken.pad")).unwrap(), b"taken");
    assert_eq!(files_in(&send), 0);
    assert_eq!(files_in(&me.work), 1);
    assert_eq!(me.offset("bob", "k1"), None);

    let size = ["--size", "100kB", "--skip-tests"];
    me.generate(&[&["bob:k1", "k1.pad"], &size[..]].concat())
        .ok();
    let key = fs::read(send.join("k1")).unwrap();
    assert_eq!(key.len(), 100_000);
    assert_eq!(fs::read(me.file("k1.pad")).unwrap(), key);
    assert_eq!(files_in(&send), 1);
    assert_eq!(files_in(&me.work), 2);
}

#[test]
fn a_key_too_small_to_use_is_refused() {
    let me = me_with_bob("toosmall");
    let mut pad = vec![0u8; 1024];
    getrandom::fill(&mut pad).unwrap();
    fs::write(me.file("cell.bin"), &pad).unwrap();
    fs::write(me.file("short.bin"), &pad[..1023]).unwrap();
    fs::write(me.file("password.bin"), b"password").unwrap();
    fs::write(me.file("empty.bin"), b"").unwrap();
    // "AAAA" is three zero bytes, and FF41D912 their CRC-32.
    let block = "--- BEGIN PADDY KEY ---\nAAAA\n--- CHECKSUM FF41D912 ---\n--- END PADDY KEY ---\n";
    fs::write(me.file("short.txt"), block).unwrap();

    for (file, size, flags) in [
        ("short.bin", 1023, &[][..]),
        ("password.bin", 8, &[]),
        ("empty.bin", 0, &[]),
        ("short.txt", 3, &["--armor"]),
    ] {
        for kind in [&[][..], &["--sending"]] {
            let flags = [&["--skip-tests"], flags, kind].concat();
            let err = me.import("bob", "k", file, &flags).code(1).stderr();
            says(&err, &format!("{file} can't be imported"));
            let too_small = format!("a key of {size} bytes is too small");
            says(&err, &too_small);
            // Refused before the randomness tests are run or skipped.
            never_says(&err, "randomness tests");
        }
    }
    assert_eq!(me.stored("bob"), 0, "a key or a temp file was left behind");
    assert_eq!(me.offset("bob", "k"), None);

    for (key, size, bytes) in [("bob:g", "1023", 1023), ("g.pad", "1kB", 1000)] {
        let err = me
            .run(&["generate", key, "--size", size, "--skip-tests"], b"")
            .code(1)
            .stderr();
        let too_small = format!("a key of {bytes} bytes is too small");
        says(&err, &too_small);
    }
    assert!(!me.dir.join("bob/send/g").exists() && !me.file("g.pad").exists());

    me.import("bob", "k", "cell.bin", &["--sending", "--skip-tests"])
        .ok();
    me.run(&["encrypt", "bob:k"], b"fits").ok();
    let err = me.run(&["encrypt", "bob:k"], b"doesn't").code(1).stderr();
    says(&err, "left at offset 1024");
}

/// A message's offset is a `u32` count of 1024-byte cells, so a key is at most
/// 4294967295 cells: 4398046510080 bytes.
#[test]
fn a_key_too_large_to_use_is_refused() {
    let me = me_with_bob("toolarge");
    for (key, size, bytes) in [
        ("bob:g", "4398046510081", "4398046510081"),
        ("g.pad", "5TB", "5000000000000"),
    ] {
        let err = me
            .generate(&[key, "--size", size, "--skip-tests"])
            .code(1)
            .stderr();
        let too_large = format!("a key of {bytes} bytes");
        says(&err, &too_large);
        says(
            &err,
            "is too large: the largest is 4398046510080 bytes (4.39 TB)",
        );
        never_says(&err, "generating");
    }
    assert!(!me.dir.join("bob/send/g").exists() && !me.file("g.pad").exists());
    let files = files_in(me.dir.join("bob/send"));
    assert_eq!(files + files_in(&me.work), 0);
}

#[cfg(unix)]
#[test]
fn a_key_is_not_imported_from_a_device_without_an_end() {
    let me = me_with_bob("import-device");
    for device in ["/dev/zero", "/dev/urandom"] {
        for flags in [&[][..], &["--armor"], &["--sending", "--skip-tests"]] {
            let err = me.import("bob", "k", device, flags).code(1).stderr();
            says(&err, &format!("{device} is a character device"));
            says(&err, "generate --entropy-file");
        }
    }
    assert_eq!(me.stored("bob"), 0, "a key or a temp file was left behind");
    assert_eq!(me.offset("bob", "k"), None);

    // A pipe is accepted: it ends.
    let mut pad = vec![0u8; 2048];
    getrandom::fill(&mut pad).unwrap();
    let import = ["keys", "bob", "import", "k", "/dev/stdin", "--skip-tests"];
    me.run(&import, &pad).ok();
    assert_eq!(fs::read(me.dir.join("bob/recv/k")).unwrap(), pad);
}

#[test]
fn rate_limit() {
    let me = alone("ratelimit");
    let start = std::time::Instant::now();
    me.generate(&[
        "slow.key",
        "--size",
        "20kB",
        "--rate-limit",
        "40kB",
        "--skip-tests",
    ])
    .ok();
    assert!(start.elapsed() >= std::time::Duration::from_millis(450));
}

#[test]
fn renaming_and_deleting_keys() {
    let (alice, bob) = alice_and_bob("keyops", "100kB");
    // A sending key named like Bob's receiving key makes `delete k1` ambiguous.
    bob.generate(&["alice:k1", "--size", "100kB", "--skip-tests"])
        .ok();
    let err = bob
        .run(&["keys", "alice", "delete", "k1", "--yes"], b"")
        .code(1)
        .stderr();
    says(&err, "--sending or --receiving");

    alice.encrypt(&[], b"x").ok();
    alice
        .run(&["keys", "bob", "rename", "k1", "main"], b"")
        .ok();
    assert_eq!(alice.offset("bob", "main"), Some(1));
    assert_eq!(alice.offset("bob", "k1"), None);
    alice.encrypt(&[], b"x").code(1);
    let enc = alice.run(&["encrypt", "bob:main"], b"y").ok().stdout();
    assert_eq!(&enc[..4], &1u32.to_le_bytes());

    bob.run(
        &["keys", "alice", "rename", "k1", "main", "--receiving"],
        b"",
    )
    .ok();
    assert!(bob.dir.join("alice/recv/main").exists());
    assert!(bob.dir.join("alice/send/k1").exists());
    bob.run(&["keys", "alice", "delete", "k1"], b"n\n").code(1);
    bob.run(&["keys", "alice", "delete", "k1", "--yes"], b"")
        .ok();
    assert!(!bob.dir.join("alice/send/k1").exists());

    // A deleted key's usage doesn't carry over to a new key with its name.
    alice
        .run(&["keys", "bob", "delete", "main", "--yes"], b"")
        .ok();
    alice
        .generate(&["bob:main", "--size", "10kB", "--skip-tests"])
        .ok();
    let enc = alice.run(&["encrypt", "bob:main"], b"z").ok().stdout();
    assert_eq!(&enc[..4], &0u32.to_le_bytes());
}

#[cfg(unix)]
#[test]
fn what_an_interrupted_run_left_behind_is_destroyed() {
    use std::io::Read;

    let (alice, bob) = alice_and_bob("leftovers", "100kB");
    let recv = bob.dir.join("alice/recv");
    let key = fs::read(recv.join("k1")).unwrap();
    // Named as temporary files, and unlocked: no run is still writing them.
    let leftovers = [".k2.paddy-4242-0", ".other.paddy-4242-2"];
    // Held open so that their contents can be read after deletion.
    let watched: Vec<fs::File> = leftovers
        .iter()
        .map(|name| {
            fs::write(recv.join(name), &key).unwrap();
            fs::File::open(recv.join(name)).unwrap()
        })
        .collect();
    // Leftover names on a hard link and a symlink to files elsewhere, which
    // anyone who can write to the directory could plant. Zeroing them would
    // destroy those files.
    let elsewhere = [bob.file("linked"), bob.file("symlinked")];
    for file in &elsewhere {
        fs::write(file, b"not a key").unwrap();
    }
    let links = [".k4.paddy-4242-3", ".k5.paddy-4242-1"];
    fs::hard_link(&elsewhere[0], recv.join(links[0])).unwrap();
    std::os::unix::fs::symlink(&elsewhere[1], recv.join(links[1])).unwrap();

    // `keys list` neither shows them nor cleans them up: all five files stay.
    let listed = bob.run(&["keys", "alice", "list"], b"").ok().text();
    never_says(&listed, "paddy-");
    assert_eq!(files_in(&recv), 5);

    // The next import into the directory cleans up, whatever its key's name.
    let export = alice.file("k1.pad");
    let import = bob.import("alice", "k3", export.to_str().unwrap(), &["--skip-tests"]);
    let err = import.ok().stderr();
    for (name, mut watched) in leftovers.iter().zip(watched) {
        says(&err, &format!("{name} (100 kB)"));
        assert!(!recv.join(name).exists(), "{name}");
        let mut left = Vec::new();
        watched.read_to_end(&mut left).unwrap();
        assert_eq!(left, vec![0u8; key.len()], "{name}");
    }
    says(&err, "an interrupted run left behind");
    assert_eq!(fs::read(recv.join("k1")).unwrap(), key);
    assert_eq!(fs::read(recv.join("k3")).unwrap(), key);

    // The links and their targets survive. The hard link is reported, as it may
    // be a leftover that was linked to; the symlink is passed over.
    for (file, link) in elsewhere.iter().zip(links) {
        assert_eq!(fs::read(file).unwrap(), b"not a key", "{link}");
        assert!(fs::symlink_metadata(recv.join(link)).is_ok(), "{link}");
    }
    says(
        &err,
        &format!("{} is a temporary file", recv.join(links[0]).display()),
    );
    says(&err, "it has another name (a hard link)");
    never_says(&err, links[1]);
    assert_eq!(files_in(&recv), 4);
}

/// Of two concurrent runs adding the same key, the first to finish stores its
/// key, and the other is refused without touching it.
#[cfg(unix)]
#[test]
fn runs_that_add_the_same_key_do_not_share_a_file() {
    use std::io::Write;
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    let me = me_with_bob("samename");
    let send = me.dir.join("bob/send");

    // Starts a `generate bob:k` whose entropy source is a FIFO that the test
    // feeds, so the test decides when the run goes on. Opening the FIFO
    // read-write doesn't block until the run opens it, and a key fits in its
    // buffer, so nothing here blocks on a run that has failed.
    let start = |name: &str| -> (Child, fs::File) {
        let pipe = me.file(&format!("{name}.pipe"));
        let made = Command::new("mkfifo").arg(&pipe).status().unwrap();
        assert!(made.success());
        let feed = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&pipe)
            .unwrap();
        let export = format!("{name}.pad");
        let run = Command::new(env!("CARGO_BIN_EXE_paddy"))
            .args([
                "generate",
                "bob:k",
                &export,
                "--skip-tests",
                "--entropy-file",
            ])
            .arg(&pipe)
            .current_dir(&me.work)
            .env("PADDY_DIR", &me.dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        (run, feed)
    };
    // Waits until `count` runs have created their temporary files.
    let wait_for_files = |count: usize| {
        let started = Instant::now();
        while files_in(&send) != count {
            assert!(
                started.elapsed() < Duration::from_secs(60),
                "{count} runs should each have a file"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    let finish = |(run, mut feed): (Child, fs::File), key: &[u8]| {
        feed.write_all(key).unwrap();
        drop(feed);
        Run {
            out: run.wait_with_output().unwrap(),
        }
    };
    let random = || {
        let mut key = vec![0u8; 8192];
        getrandom::fill(&mut key).unwrap();
        key
    };
    let (first_key, second_key) = (random(), random());

    let first = start("first");
    wait_for_files(1);
    let second = start("second");
    wait_for_files(2);

    finish(first, &first_key).ok();
    assert_eq!(fs::read(send.join("k")).unwrap(), first_key);
    assert_eq!(fs::read(me.file("first.pad")).unwrap(), first_key);

    let err = finish(second, &second_key).code(1).stderr();
    says(&err, "already has a sending key");
    assert_eq!(fs::read(send.join("k")).unwrap(), first_key);
    assert_eq!(files_in(&send), 1);
    assert_eq!(me.offset("bob", "k"), Some(0));
    // A key that wasn't stored isn't exported: nobody else should hold a key
    // that this side doesn't.
    assert!(!me.file("second.pad").exists());
    let left: Vec<_> = fs::read_dir(&me.work).unwrap().collect();
    assert_eq!(left.len(), 3, "two pipes and an export: {left:?}");
}
