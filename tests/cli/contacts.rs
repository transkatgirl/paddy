//! Contacts, and the editor that their cards and `keys.toml` are opened in.

use super::{alone, says};

#[test]
fn contacts_lifecycle() {
    let me = alone("contacts");
    me.run(&["contacts", "list"], b"").ok();
    me.run(&["contacts", "add", "alice"], b"").ok();
    me.run(&["contacts", "add", "alice"], b"").code(1);
    me.run(&["contacts", "add", "Alice"], b"").code(2);
    me.run(&["contacts", "add", "a-b"], b"").code(2);

    // Interactive: a bad username, a taken one, a good one; the four standard
    // fields; a custom field; a standard field's name (refused); a blank.
    let answers = "Bob\nalice\nbob\nBob Smith\nBobby\nhe/him\nLikes pads\nSignal\nbob.01\nName\n\n";
    me.run(&["contacts", "add"], answers.as_bytes()).ok();

    let list = me.run(&["contacts", "list"], b"").ok().text();
    let lines: Vec<&str> = list.lines().collect();
    assert!(lines[0].starts_with("USERNAME"), "{list}");
    assert!(lines[1].starts_with("alice"), "{list}");
    assert!(
        lines[2].contains("Bob Smith") && lines[2].contains("Bobby") && lines[2].contains("he/him"),
        "{list}"
    );
    assert!(
        !list.contains("Likes pads"),
        "list shows only Name, AKA, Pronouns:\n{list}"
    );

    me.generate(&["bob:k1", "--size", "10kB", "--skip-tests"])
        .ok();
    let info = me.run(&["contacts", "info", "bob"], b"").ok().text();
    says(&info, "Description: Likes pads");
    says(&info, "Signal:");
    says(&info, "bob.01");
    says(&info, "1 sending, 0 receiving");
    assert!(!info.contains("k1"), "keynames are not shown:\n{info}");

    me.run(&["contacts", "rename", "bob", "alice"], b"").code(1);
    me.run(&["contacts", "rename", "bob", "robert"], b"").ok();
    me.run(&["contacts", "info", "bob"], b"").code(1);
    assert!(me.dir.join("robert/send/k1").exists());

    me.run(&["contacts", "delete", "robert"], b"n\n").code(1);
    assert!(me.dir.join("robert").exists());
    me.run(&["contacts", "delete", "robert", "--yes"], b"").ok();
    assert!(!me.dir.join("robert").exists());
}

/// Refused, not waited for: the adding run takes the contact's lock to
/// install its key, and deleting or renaming holds that lock, so waiting for
/// the run's file would deadlock.
#[cfg(unix)]
#[test]
fn a_contact_is_not_deleted_or_renamed_while_a_key_is_being_added() {
    use super::{Run, files_in, me_with_bob};
    use std::fs;
    use std::io::Write;
    use std::path::Path;
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    let me = me_with_bob("delete-while-adding");
    me.generate(&["bob:old", "--size", "10kB", "--skip-tests"])
        .ok();
    let old = fs::read(me.dir.join("bob/send/old")).unwrap();
    let paddy = |args: &[&str]| -> Child {
        Command::new(env!("CARGO_BIN_EXE_paddy"))
            .args(args)
            .current_dir(&me.work)
            .env("PADDY_DIR", &me.dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };
    // A run that doesn't end in time is killed, with `others`, so that a
    // deadlock fails the test instead of hanging it.
    let finish = |mut run: Child, others: &mut [&mut Child], what: &str| -> Run {
        let started = Instant::now();
        while run.try_wait().unwrap().is_none() {
            if started.elapsed() > Duration::from_secs(60) {
                let _ = run.kill();
                for other in others.iter_mut() {
                    let _ = other.kill();
                }
                panic!("{what} did not end");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Run {
            out: run.wait_with_output().unwrap(),
        }
    };
    let wait_for_file = |dir: &Path, count: usize| {
        let started = Instant::now();
        while files_in(dir) != count {
            assert!(
                started.elapsed() < Duration::from_secs(60),
                "the run should have a file that it is writing"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    let mut key = vec![0u8; 8192];
    getrandom::fill(&mut key).unwrap();

    // Both ways of adding a key read it from a FIFO that the test feeds, so
    // the test decides when the run goes on. The FIFO is opened read-write,
    // which doesn't wait for the run to open it, and its buffer holds the key.
    for (name, kind, files) in [("made", "send", 2), ("imported", "recv", 1)] {
        let pipe = me.file(&format!("{name}.pipe"));
        assert!(
            Command::new("mkfifo")
                .arg(&pipe)
                .status()
                .unwrap()
                .success()
        );
        let mut feed = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&pipe)
            .unwrap();
        let pipe = pipe.to_str().unwrap();
        let mut adding = match kind {
            "send" => paddy(&[
                "generate",
                "bob:new",
                "--skip-tests",
                "--entropy-file",
                pipe,
            ]),
            _ => paddy(&["keys", "bob", "import", "new", pipe, "--skip-tests"]),
        };
        let stored = me.dir.join("bob").join(kind);
        wait_for_file(&stored, files);
        // The run locks its file just after creating it.
        std::thread::sleep(Duration::from_millis(100));

        let renaming = paddy(&["contacts", "rename", "bob", "robert"]);
        let err = finish(renaming, &mut [&mut adding], "contacts rename").refused();
        says(&err, "a key is being generated or imported for bob");
        says(&err, "so nothing was renamed");
        says(&err, "and rename the contact again");
        assert!(me.dir.join("bob").exists() && !me.dir.join("robert").exists());

        let deleting = paddy(&["contacts", "delete", "bob", "--yes"]);
        let err = finish(deleting, &mut [&mut adding], "contacts delete").refused();
        says(&err, "a key is being generated or imported for bob");
        says(&err, "so nothing was deleted");
        says(&err, "and delete the contact again");
        assert_eq!(fs::read(me.dir.join("bob/send/old")).unwrap(), old);
        assert_eq!(files_in(&stored), files);

        feed.write_all(&key).unwrap();
        drop(feed);
        finish(adding, &mut [], "adding the key").ok();
        assert_eq!(fs::read(stored.join("new")).unwrap(), key);
    }

    me.run(&["contacts", "rename", "bob", "robert"], b"").ok();
    assert!(!me.dir.join("bob").exists());
    assert_eq!(fs::read(me.dir.join("robert/send/old")).unwrap(), old);
    for kind in ["send", "recv"] {
        assert_eq!(
            fs::read(me.dir.join("robert").join(kind).join("new")).unwrap(),
            key
        );
    }
    me.run(&["contacts", "delete", "robert", "--yes"], b"").ok();
    assert!(!me.dir.join("robert").exists());
}

#[test]
fn renaming_a_contact_waits_for_a_run_that_is_using_it() {
    use super::me_with_bob;
    use std::fs;
    use std::process::{Command, Stdio};
    use std::time::Duration;

    let me = me_with_bob("rename-waits");
    me.generate(&["bob:k1", "--size", "10kB", "--skip-tests"])
        .ok();
    let key = fs::read(me.dir.join("bob/send/k1")).unwrap();
    // Hold the contact's lock, as a run that is using one of Bob's keys does.
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(me.dir.join("bob/.lock"))
        .unwrap();
    lock.lock().unwrap();

    let mut renaming = Command::new(env!("CARGO_BIN_EXE_paddy"))
        .args(["contacts", "rename", "bob", "robert"])
        .current_dir(&me.work)
        .env("PADDY_DIR", &me.dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let ended = renaming.try_wait().unwrap();
    if ended.is_some() {
        let said = renaming.wait_with_output().unwrap().stderr;
        panic!(
            "a contact in use was not waited for:\n{}",
            String::from_utf8_lossy(&said)
        );
    }
    assert!(me.dir.join("bob/send/k1").exists() && !me.dir.join("robert").exists());

    // Closed, not just unlocked: Windows doesn't rename a directory while a
    // file in it is open.
    drop(lock);
    let renamed = renaming.wait_with_output().unwrap();
    assert!(
        renamed.status.success(),
        "{}",
        String::from_utf8_lossy(&renamed.stderr)
    );
    assert!(!me.dir.join("bob").exists());
    assert_eq!(fs::read(me.dir.join("robert/send/k1")).unwrap(), key);
    me.run(&["encrypt", "robert:k1"], b"hello").ok();
    assert_eq!(me.offset("robert", "k1"), Some(1));
}

/// `sh` scripts stand in for the user's editor.
#[cfg(unix)]
#[test]
fn editing_cards_and_keys() {
    use super::script;
    use std::fs;

    let me = alone("editing");
    me.run(&["contacts", "add", "alice"], b"").ok();
    let editor = script(
        &me.work,
        "editor.sh",
        r#"printf 'Pronouns = "they/them"\n' >> "$1""#,
    );
    let broken = script(&me.work, "broken.sh", r#"echo 'not = valid = toml' > "$1""#);

    me.run_with(
        &["contacts", "edit", "alice"],
        b"",
        &[("EDITOR", editor.to_str().unwrap())],
    )
    .ok();
    let info = me.run(&["contacts", "info", "alice"], b"").ok().text();
    says(&info, "Pronouns: they/them");

    // `EDITOR` is a shell command: the program and any arguments before the
    // file can have spaces in them if they are quoted.
    let spaced = me.work.join("my editors");
    fs::create_dir_all(&spaced).unwrap();
    let field = script(
        &spaced,
        "add field.sh",
        r#"printf '%s = "%s"\n' "$1" "$2" >> "$3""#,
    );
    let command = format!("\"{}\" Signal \"alice 01\"", field.display());
    let edit = ["contacts", "edit", "alice"];
    me.run_with(&edit, b"", &[("EDITOR", command.as_str())])
        .ok();
    let info = me.run(&["contacts", "info", "alice"], b"").ok().text();
    let added = |line: &str| line.starts_with("Signal:") && line.ends_with(" alice 01");
    assert!(info.lines().any(added), "{info}");
    // An unclosed quote is an error, not some other command.
    let unclosed = &command[..command.len() - 1];
    let err = me
        .run_with(&edit, b"", &[("EDITOR", unclosed)])
        .code(1)
        .stderr();
    says(&err, "editor");
    says(&err, "exited with");

    let err = me
        .run_with(
            &["keys", "alice", "edit"],
            b"n\n",
            &[("VISUAL", broken.to_str().unwrap())],
        )
        .ok()
        .stderr();
    says(&err, "is not valid");
    me.run(&["keys", "alice", "list"], b"").code(1);
}
