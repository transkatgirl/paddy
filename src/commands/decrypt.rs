use super::crypt::{Input, Output, ResolvedKey, format_of};
use crate::armor;
use crate::cli::DecryptArgs;
use crate::fsutil::read_full;
use crate::interrupt;
use crate::label::{self, Armor, Label};
use crate::pad::{KeyFile, NoRoom, cell_offset, erased_at};
use crate::paper::Paper;
use crate::store::KeyKind;
use crate::ui;
use anyhow::{Result, anyhow, bail};
use paddy_core::{Error, Format};
use std::io::{self, BufReader, Read, Seek, SeekFrom};

const NOT_AUTHENTIC: &str = "it was modified or truncated, or doesn't match this key and offset";

/// Error-message text on how to put a receiving key back in step with the
/// sender's: each of these moves the stored offset past a later message.
/// `--full-scan` is left out if it was given.
fn resync_hint(full_scan: bool) -> &'static str {
    if full_scan {
        "give this message's --offset, or decrypt an unordered message from the sender"
    } else {
        "give this message's --offset, use --full-scan to try it at every other offset, or \
         decrypt an unordered message from the sender"
    }
}

/// The format that a text block states: `code` is the first byte of its
/// contents, if it has any (see `paddy_core::Format`).
///
/// The code is untrusted, and only selects how the message is read: the tag
/// covers the format, so a message read as the wrong one fails
/// authentication.
fn stated_by(code: Option<u8>) -> Result<Format> {
    let Some(code) = code else {
        bail!("the block is empty");
    };
    let Some(format) = Format::from_code(code) else {
        bail!(
            "message doesn't state its format: its first byte is {code}, not {unordered} \
             (unordered) or {sequential} (sequential)",
            unordered = Format::Unordered as u8,
            sequential = Format::Sequential as u8,
        );
    };
    Ok(format)
}

/// The decoded input to `decrypt`.
struct Received {
    /// The message. From a block it is in memory, without the format's code
    /// that preceded it (see `code`). Otherwise it is the input as it came:
    /// a file is read as it is needed, so that it needn't fit in memory.
    ///
    /// A paper block yields only its most likely reading; no alternatives
    /// are tried.
    contents: Input,
    paper: Option<Paper>,
    /// The first byte of a block's contents, if it has any: the code of the
    /// message's format (see [`Received::format`]).
    code: Option<u8>,
    /// `None` if the input had no block (see [`label::find_block`]) and is
    /// taken as a raw message.
    block: Option<Label>,
}

impl Received {
    /// Returns the message's format. A block states it in its first byte
    /// (see [`stated_by`]); raw input has the one the command line implies
    /// (`wants_sequential`).
    ///
    /// Errors if a block is empty or its first byte isn't a format's code.
    fn format(&self, wants_sequential: bool) -> Result<Format> {
        match self.block {
            None => Ok(format_of(wants_sequential)),
            Some(_) => stated_by(self.code),
        }
    }

    /// The offset that an unordered message states, if the message is long
    /// enough to state one.
    fn stated_offset(&mut self) -> Result<Option<u32>> {
        let mut offset = [0u8; 4];
        let contents = &mut self.contents;
        let read = contents
            .rewind()
            .and_then(|()| read_full(contents, &mut offset));
        let read = read.map_err(|e| self.contents.error(e))?;
        Ok(Format::Unordered.stated_offset(&offset[..read]))
    }

    /// `error`, for a message that couldn't be authenticated, with the
    /// misreading hints. They go with any such error, not only a bad tag:
    /// misread paper or unlabelled text is as likely to fail on its format
    /// byte, its length or its stated offset.
    fn unauthenticated(&mut self, error: anyhow::Error) -> anyhow::Error {
        anyhow!("{error:#}{}{}", self.suspicion(), self.unlabelled_text())
    }

    /// Error-message suffix for an unauthenticated message read from paper
    /// (see [`Paper::suspicion`]); empty otherwise.
    fn suspicion(&self) -> String {
        self.paper
            .as_ref()
            .map(Paper::suspicion)
            .unwrap_or_default()
    }

    /// Error-message suffix for an unauthenticated message whose input was
    /// taken as raw but is text: most likely a block that lost its BEGIN
    /// line. Empty otherwise.
    ///
    /// A diagnostic only, never grounds for refusal: the tag alone decides.
    fn unlabelled_text(&mut self) -> String {
        // Input that can't be read now isn't said to be anything.
        if self.block.is_some() || !is_text(&mut self.contents).unwrap_or(false) {
            return String::new();
        }
        format!(
            ". The input is text with no `--- BEGIN PADDY ... ---` line in its first {} bytes, \
             so it was read as a binary message",
            label::BLOCK_SEARCH_LEN
        )
    }
}

/// Whether `input` starts as text: UTF-8 with no control characters but
/// whitespace, and with more to it than whitespace. Only as much as
/// [`label::find_block`] searches is looked at, as the input needn't fit in
/// memory.
fn is_text(input: &mut Input) -> io::Result<bool> {
    input.rewind()?;
    let mut start = vec![0u8; label::BLOCK_SEARCH_LEN];
    let read = read_full(input, &mut start)?;
    let text = match std::str::from_utf8(&start[..read]) {
        Ok(text) => text,
        // A character that goes on past what is looked at.
        Err(e) if e.error_len().is_none() && read == start.len() => {
            std::str::from_utf8(&start[..e.valid_up_to()]).expect("this much is valid")
        }
        Err(_) => return Ok(false),
    };
    let laid_out = |c: char| !c.is_control() || c.is_whitespace();
    Ok(text.chars().all(laid_out) && !text.trim().is_empty())
}

/// Decodes `input` from a block, if it has one (see [`label::find_block`]);
/// otherwise takes it as a raw message, without reading the rest of it.
fn receive(mut input: Input) -> Result<Received> {
    // As much as [`label::find_block`] looks at.
    let mut head = vec![0; label::BLOCK_SEARCH_LEN + 1];
    let read = read_full(&mut input, &mut head).map_err(|e| input.error(e))?;
    head.truncate(read);
    let Some((label, line_no, rest)) = label::find_block(&head) else {
        return Ok(Received {
            contents: input,
            paper: None,
            code: None,
            block: None,
        });
    };
    // The block goes on from the end of its BEGIN line. It is decoded into
    // memory: the message in it has to be read more than once.
    let body = (head.len() - rest.len()) as u64;
    let sought = input.seek(SeekFrom::Start(body));
    sought.map_err(|e| input.error(e))?;
    let (mut contents, paper) = match label {
        Label::Paper => {
            let mut text = Vec::new();
            let read = input.read_to_end(&mut text);
            read.map_err(|e| input.error(e))?;
            let paper = Paper::read(&text, line_no)?;
            (paper.message().to_vec(), Some(paper))
        }
        Label::Armor(Armor::Message) => {
            let mut contents = Vec::new();
            // Whether the block had a checksum (the return value) is
            // ignored: the tag authenticates the message either way.
            let body = BufReader::new(&mut input);
            armor::decode_body(Armor::Message, body, line_no, &mut contents)?;
            (contents, None)
        }
        Label::Armor(Armor::Key) => bail!("input is a {label} block, not a message"),
    };
    let code = (!contents.is_empty()).then(|| contents.remove(0));
    Ok(Received {
        contents: Input::memory(contents),
        paper,
        code,
        block: Some(label),
    })
}

/// The cell where a message is tried first, and where that cell came from.
/// The source only affects the error message (see [`Refusal::into_error`]).
#[derive(Clone, Copy)]
enum Start {
    /// Stated by an unordered message, or by `--offset` for a sequential one.
    Stated(u32),
    /// The recorded cell where the next sequential message is expected.
    Expected(u32),
}

impl Start {
    fn cell(self) -> u32 {
        match self {
            Start::Stated(cell) | Start::Expected(cell) => cell,
        }
    }
}

/// Why a message wasn't decrypted at the cell where [`try_at`] tried
/// it. Nothing has been written, and no pad that could be used has been
/// erased. But for [`Refusal::TooShort`] it may still be authentic elsewhere
/// in the key.
enum Refusal {
    /// Shorter than an empty message.
    TooShort {
        len: u64,
        min: u64,
    },
    NoRoom(NoRoom),
    /// The cell is erased, and with it the MAC key, so the tag can't be
    /// checked. What an interrupted erasure had left of the cells that the
    /// message would use is erased now (see `paddy_core::Error`).
    PadGone(u32),
    /// The MAC key is there and the tag doesn't verify.
    NotAuthentic,
}

impl Refusal {
    /// The error for a message refused where it was tried first. With
    /// `full_scan` it goes into the warning that precedes the scan (see
    /// [`find_authentic`]), so the `--full-scan` hint is left out.
    fn into_error(self, start: Start, full_scan: bool) -> anyhow::Error {
        match (self, start) {
            (Refusal::TooShort { len, min }, _) => {
                anyhow!("message is too short: {len} bytes, and the shortest is {min}")
            }

            (Refusal::NoRoom(no_room), Start::Expected(_)) if no_room.remaining.is_some() => {
                let scan = if full_scan { "" } else { " or --full-scan" };
                anyhow!(
                    "{no_room}, where the next sequential message is expected, so this is not \
                     the next message sent with this key: it was sent earlier, was modified, or \
                     doesn't match this key. A message sent earlier needs --offset{scan}, unless \
                     it has been decrypted already"
                )
            }
            // Also for an expected cell past the end of the key (`remaining`
            // is `None`): the record is at fault there, not the message.
            (Refusal::NoRoom(no_room), _) => no_room.into(),

            (Refusal::PadGone(cell), Start::Expected(_)) => anyhow!(
                "{destroyed}, and that is where the next sequential message is expected, so \
                 this key has lost its place: {hint}",
                destroyed = erased_at(cell),
                hint = resync_hint(full_scan),
            ),
            // Can't claim it was decrypted before: with the MAC key gone, a
            // replay is indistinguishable from junk or a forgery.
            (Refusal::PadGone(cell), Start::Stated(_)) => anyhow!(
                "{destroyed}, so this message can't be authenticated or decrypted. If it is \
                 authentic, it or a copy of it was decrypted before, which erased the pad",
                destroyed = erased_at(cell),
            ),

            (Refusal::NotAuthentic, Start::Expected(cell)) => anyhow!(
                "message failed authentication: {NOT_AUTHENTIC}. It was tried at offset \
                 {offset}, where the next sequential message is expected. If an earlier message \
                 never arrived, this key is out of step with the sender's: {hint}",
                offset = cell_offset(cell),
                hint = resync_hint(full_scan),
            ),
            (Refusal::NotAuthentic, Start::Stated(_)) => {
                anyhow!("message failed authentication: {NOT_AUTHENTIC}")
            }
        }
    }
}

/// A message that is being tried in a key.
struct Attempt<'a> {
    /// The key. Its pad's offset is the receiver's place (see [`run`]),
    /// wherever the message is tried.
    key: KeyFile,
    format: Format,
    /// What the message is read from, each time that it is tried.
    message: &'a mut Input,
    output: Output,
}

/// The error for a message that couldn't be authenticated (see [`Refusal`]
/// and [`not_found`]). A distinct type so that [`run`] adds its misreading
/// hints to this and not to the other errors of [`find_authentic`]: an
/// unreadable key, or an authentic message that can't be decrypted.
struct Unauthenticated(anyhow::Error);

/// Decrypts a message:
///
/// 1. Decode the input, which gives the cell to try the message at first:
///    the one an unordered message states, else `--offset`, else the
///    recorded place (stored keys only).
/// 2. Decrypt it there (see [`find_authentic`]), which authenticates it,
///    writes its data, and only then erases its pad (see
///    `paddy_core::Pad::decrypt`). A message that isn't authentic changes
///    nothing that could be used: at most, what an interrupted erasure had
///    left of the cells that it names is erased.
/// 3. Record the new place.
pub fn run(args: DecryptArgs) -> Result<()> {
    let key = ResolvedKey::resolve(args.key, KeyKind::Recv)?;
    // `--offset`, as a cell number.
    let given = args.offset;
    let mut received = receive(Input::open(args.input.as_deref())?)?;

    let wants_sequential = args.sequential || given.is_some();
    let format = received
        .format(wants_sequential)
        .map_err(|error| received.unauthenticated(error))?;
    if let Some(label) = received.block
        && format == Format::Unordered
        && wants_sequential
    {
        bail!("input is an unordered {label} block, but --sequential or --offset was given");
    }

    let mut record = key.lock_record()?;
    // Where the next sequential message is expected: cell 0 if a stored key
    // has no entry, `None` for a key file.
    let place = record
        .as_ref()
        .map(|(keys, name)| keys.get(KeyKind::Recv, name).unwrap_or(0));

    let start = match format {
        // A message that is too short to state an offset is refused for
        // that, wherever it is tried.
        Format::Unordered => Start::Stated(received.stated_offset()?.unwrap_or(0)),
        Format::Sequential => match (given, place) {
            (Some(cell), _) => Start::Stated(cell),
            (None, Some(cell)) => Start::Expected(cell),
            (None, None) => bail!(
                "a key file has no record of what has been received, so a sequential \
                 message needs --offset (0 for the first message sent with the key). With \
                 --full-scan, that is only where the search starts. Import the key to have \
                 its offset tracked"
            ),
        },
    };

    // Stays open, and so locked, until the pad is erased. Its pad's offset
    // is the place on record, which `paddy_core` moves past a message whose
    // pad is spent. A key file has no place, and its offset isn't looked at.
    let mut key_file = KeyFile::open(&key.path)?;
    key_file.pad.offset = place.unwrap_or(0);
    // Opened now, so that a path that can't be written to is refused before
    // the message is read through, at every offset with `--full-scan`.
    // Written to when `paddy_core` first writes to it, which is once the
    // message is authentic and before its pad is erased, so that a failed
    // write can be retried. Synced (`secret`), as the pad is about to go.
    let output = Output::open(args.output.as_deref(), true, &key_file)?;
    // Written over while it is read, the message would be lost.
    if output.replaces(&received.contents) {
        received.contents.load()?;
    }
    let mut attempt = Attempt {
        key: key_file,
        format,
        message: &mut received.contents,
        output,
    };
    let found = find_authentic(&mut attempt, start, args.full_scan);

    // The place has moved to just past this message if its pad is spent,
    // unless it was already further on. This is how an unordered message,
    // or one that `--full-scan` found, resynchronizes a receiver that fell
    // behind the sender. It moves even if the pad couldn't be erased: the
    // data is out, and the sender's next message starts after this one.
    let next = attempt.key.pad.offset;
    let recorded = match &mut record {
        Some((keys, name)) if Some(next) != place => keys.advance(KeyKind::Recv, name, next),
        _ => Ok(()),
    };
    // Closes the key and the output, and lets go of the message.
    drop(attempt);
    let found = found
        .and_then(|found| found.map_err(|Unauthenticated(error)| received.unauthenticated(error)));
    // Where the next sequential message is expected, if the sender has sent
    // none since this one.
    let expected = cell_offset(next);
    match (found, recorded) {
        (found, Ok(())) => found,
        (Ok(()), Err(unrecorded)) => Err(unrecorded.context(format!(
            "the message was decrypted, but this key's new offset could not be recorded: the \
             next sequential message needs --offset {expected}"
        ))),
        // The place only moves past a message that is authentic, so this is
        // one whose pad is spent and that failed all the same: say both.
        (Err(failed), Err(unrecorded)) => Err(anyhow!(
            "{failed:#}. Nor could this key's new offset be recorded ({unrecorded:#}): the next \
             sequential message needs --offset {expected}"
        )),
    }
}

/// Decrypts the message at `start` (see [`try_at`]). With `full_scan`, a
/// message refused there is then tried at every other cell (see [`scan`]),
/// after a warning.
///
/// Without `full_scan` the tag is checked against at most one MAC key, so a
/// forgery gets one attempt (see "Authentication is bounded" in the README). A
/// sequential message is not retried one message back: where that is depends
/// on the message's length, which a forger chooses.
///
/// The inner `Err` is a message that couldn't be authenticated. The outer
/// one is anything else (see [`try_at`]).
fn find_authentic(
    attempt: &mut Attempt<'_>,
    start: Start,
    full_scan: bool,
) -> Result<Result<(), Unauthenticated>> {
    let origin = start.cell();
    let refusal = match try_at(attempt, origin)? {
        Ok(()) => return Ok(Ok(())),
        Err(refusal) => refusal,
    };
    let pointless = matches!(refusal, Refusal::TooShort { .. });
    let error = refusal.into_error(start, full_scan);
    if !full_scan || pointless {
        return Ok(Err(Unauthenticated(error)));
    }

    ui::warn(format!(
        "this message can't be decrypted at offset {origin}: {error:#}. --full-scan now tries \
         it at every other offset that still has its pad, the nearest first",
        origin = cell_offset(origin),
    ));
    match scan(attempt, origin)? {
        Ok(found) => {
            ui::warn(format!(
                "this message is authentic at offset {found}, not at offset {origin}: it was \
                 decrypted there",
                found = cell_offset(found),
                origin = cell_offset(origin),
            ));
            Ok(Ok(()))
        }
        // The first refusal isn't repeated: it was in the warning.
        Err(not_found) => Ok(Err(not_found)),
    }
}

/// Tries the message at `cell`: if it is authentic there, writes its data and
/// erases its pad. Every attempt goes through here.
///
/// An unordered message is tried here whatever offset it states, which is no
/// part of what makes it authentic: its tag covers the cell where it is
/// tried.
///
/// The inner `Err` (see [`Refusal`]) has changed no pad that could be used.
/// The outer one is a message that is authentic here and can't be decrypted,
/// or a failure to read the key, erase the pad or write the data.
fn try_at(attempt: &mut Attempt<'_>, cell: u32) -> Result<Result<(), Refusal>> {
    let sought = attempt.message.rewind();
    sought.map_err(|e| attempt.message.error(e))?;
    let (message, output) = (&mut *attempt.message, &mut attempt.output);
    let pad = &mut attempt.key.pad;
    // Ctrl-C is put off from the first write to the output (see `Output`),
    // which comes before the pad is erased. A message that was decrypted
    // before has its pad erased with nothing written, so it is put off from
    // there too: stopping partway would leave the stored offset behind pad
    // that is erased.
    let decrypted = pad.decrypt_with(Some(cell), message, output, attempt.format, interrupt::hold);
    let Err(error) = decrypted else {
        return Ok(Ok(()));
    };

    let key = &attempt.key;
    let refusal = match error {
        Error::NotAuthentic => Refusal::NotAuthentic,
        Error::TooShort { len, min } => Refusal::TooShort { len, min },
        Error::NoRoom {
            cell,
            cells,
            pad_cells,
        } => Refusal::NoRoom(key.no_room(cell, cells, pad_cells)),
        Error::Erased { cell } => Refusal::PadGone(cell),

        // Its MAC key is there and its tag verified. No `--full-scan`
        // hint: the tag covers the offset, so there is nowhere else to
        // look.
        Error::AlreadyDecrypted { cell: gone } => bail!(
            "this message is authentic at offset {offset}, but {destroyed}, so it can't be \
             decrypted: it or a copy of it was decrypted before, which erased the pad. An \
             earlier run was interrupted while erasing the pad there, and what was left of \
             it has now been erased",
            offset = cell_offset(cell),
            destroyed = erased_at(gone),
        ),
        Error::BadLength { stated, held } => bail!(
            "this message is authentic, but it is shorter than the data length it states \
             ({held} of {stated} bytes): its sender made it wrongly"
        ),
        // Nothing is erased yet.
        Error::Output(e) => return Err(attempt.output.error(e)),
        Error::Input(e) => return Err(attempt.message.error(e)),
        // Only a file can: what is in memory reads the same twice.
        Error::Changed => bail!(
            "the message changed while it was being decrypted, so the data that was \
             written is not authentic. No pad was erased: decrypt the message again"
        ),
        Error::Erase(e) => {
            return Err(anyhow!(e).context(format!(
                "the message was decrypted, but the pad that it used in {} could not be \
                 erased (decrypting the message again finishes erasing it)",
                key.path().display()
            )));
        }
        // Also pad that an interrupted erasure had left, and that
        // couldn't be erased.
        Error::Pad(e) => {
            return Err(
                anyhow!(e).context(format!("could not access key {}", key.path().display()))
            );
        }
        other => return Err(anyhow!(other)),
    };
    Ok(Err(refusal))
}

/// The error for a message that [`scan`] didn't find, having checked its tag
/// at `tried` cells.
fn not_found(tried: u64) -> Unauthenticated {
    let whereabouts = "where the key has room for it and pad that isn't erased";
    let why = match tried {
        0 => format!("there is no other offset {whereabouts}"),
        1 => format!("it is not authentic at the one other offset {whereabouts}"),
        tried => format!("it is not authentic at any of the {tried} other offsets {whereabouts}"),
    };
    Unauthenticated(anyhow!("--full-scan did not find this message: {why}"))
}

/// `--full-scan`: tries the message (see [`try_at`]) at every cell but
/// `origin` that isn't erased, nearest first (see [`KeyFile::cells_around`]).
/// Returns the cell where it was decrypted. Writes nothing to the key where
/// the message isn't authentic.
///
/// The tag covers the offset, so the message is authentic at one cell at
/// most, whatever offset it states or the receiver expected. The cost is the
/// single attempt of [`find_authentic`]: each cell tried gives a forgery
/// another, under another MAC key.
fn scan(attempt: &mut Attempt<'_>, origin: u32) -> Result<Result<u32, Unauthenticated>> {
    let mut tried = 0;
    for cell in attempt.key.cells_around(origin) {
        // An erased cell has no MAC key to check the tag with. That takes
        // one small read to find out, where [`try_at`] would go over every
        // cell that the message would use there, to finish an interrupted
        // erasure. A key that has been in use is mostly erased cells.
        if attempt.key.is_erased(cell)? {
            continue;
        }
        match try_at(attempt, cell)? {
            Ok(()) => return Ok(Ok(cell)),
            Err(Refusal::NotAuthentic) => tried += 1,
            // No room: no tag check. (The other two don't occur: the cell
            // isn't erased, and a message that is too short isn't looked
            // for.)
            Err(Refusal::NoRoom(_) | Refusal::PadGone(_) | Refusal::TooShort { .. }) => {}
        }
    }
    Ok(Err(not_found(tried)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{random_file, temp_path};

    fn received(input: &[u8]) -> Result<Received> {
        receive(Input::memory(input.to_vec()))
    }

    /// The message that `received` holds.
    fn message_of(received: &mut Received) -> Vec<u8> {
        let mut rest = Vec::new();
        received.contents.rewind().unwrap();
        received.contents.read_to_end(&mut rest).unwrap();
        rest
    }

    #[test]
    fn only_text_that_was_taken_as_it_is_is_said_to_be_text() {
        let as_it_is = |input: &[u8]| {
            let mut received = received(input).unwrap();
            assert!(received.block.is_none() && received.paper.is_none());
            for (wants_sequential, format) in
                [(false, Format::Unordered), (true, Format::Sequential)]
            {
                assert_eq!(received.format(wants_sequential).unwrap(), format);
            }
            assert_eq!(message_of(&mut received), input);
            received.unlabelled_text()
        };
        for text in ["no label\n", "0000-0000\r\n\tAAAA==", "caf\u{e9} au lait"] {
            let said = as_it_is(text.as_bytes());
            assert!(said.contains("The input is text"), "{text:?}: {said}");
            assert!(said.contains("in its first 65536 bytes"), "{said}");
        }
        for other in [
            &b""[..],
            b" \r\n\t",
            &[0; 40],
            b"caf\xE9 au lait",
            b"\x1b[1mbold\x1b[0m",
            &[0x80; 12],
        ] {
            assert_eq!(as_it_is(other), "", "{other:?}");
        }

        let message = [7u8; 29];
        for format in [Format::Unordered, Format::Sequential] {
            let contents = [&[format as u8][..], &message].concat();
            let block = armor::encode(Armor::Message, &contents, false);
            let mut received = received(block.as_bytes()).unwrap();
            assert_eq!(received.block, Some(Armor::Message.label()));
            assert!(received.paper.is_none());
            for wants_sequential in [false, true] {
                assert_eq!(received.format(wants_sequential).unwrap(), format);
                assert_eq!(message_of(&mut received), message);
            }
            assert_eq!(received.unlabelled_text(), "");
        }
        // No format code: empty, 0, 3, and ASCII '1' (0x31, not the byte 1).
        for contents in [&[][..], &[0; 30], &[3; 30], b"1 is a digit here"] {
            let block = armor::encode(Armor::Message, contents, false);
            let mut received = received(block.as_bytes()).unwrap();
            assert!(received.format(false).is_err(), "{contents:?}");
            assert_eq!(received.unlabelled_text(), "");
        }
        let key = armor::encode(Armor::Key, &[1; 30], true);
        let Err(err) = received(key.as_bytes()) else {
            panic!("a key block was received as a message");
        };
        assert!(err.to_string().contains("not a message"), "{err}");
    }

    /// Only the start of the input is looked at, wherever that ends.
    #[test]
    fn text_is_told_from_other_input_by_its_start() {
        let start = label::BLOCK_SEARCH_LEN;
        let text = |input: &[u8]| is_text(&mut Input::memory(input.to_vec())).unwrap();
        // A two-byte character at the end of the start, and across it.
        for at in [start - 2, start - 1] {
            let mut input = vec![b'a'; start + 10];
            input[at..at + 2].copy_from_slice("\u{e9}".as_bytes());
            assert!(text(&input), "{at}");
        }
        // Half of a character isn't text, nor is a control character.
        let mut input = vec![b'a'; start + 10];
        input[start - 2] = 0xC3;
        assert!(!text(&input));
        input[start - 2] = 0x1b;
        assert!(!text(&input));
        // What comes after the start isn't looked at.
        input[start - 2] = b'a';
        input[start] = 0x1b;
        assert!(text(&input));
        // Input that ends in the middle of a character.
        assert!(!text(b"caf\xC3"));
        // Whitespace alone isn't text, however much of it there is.
        assert!(!text(&vec![b' '; start + 10]));

        // A message in a file is looked at where it is.
        let (path, _) = random_file("decrypt-text", 2 * start);
        let mut file = Input::open(Some(&path)).unwrap();
        assert!(!is_text(&mut file).unwrap());
        std::fs::write(&path, vec![b'a'; 2 * start]).unwrap();
        assert!(is_text(&mut Input::open(Some(&path)).unwrap()).unwrap());
    }

    /// A block is found in a file as it is in memory, and a message that
    /// isn't in one is left in its file.
    #[test]
    fn input_is_received_from_a_file_as_it_is_from_memory() {
        let message = [7u8; 2000];
        let contents = [&[Format::Sequential as u8][..], &message].concat();
        let block = armor::encode(Armor::Message, &contents, true);
        let path = temp_path("decrypt-receive");
        // After other text, and after more of it than is searched.
        for (before, found) in [(0, true), (1000, true), (label::BLOCK_SEARCH_LEN, false)] {
            let input = ["x\n".repeat(before / 2), block.clone()].concat();
            std::fs::write(&path, &input).unwrap();
            let mut received = receive(Input::open(Some(&path)).unwrap()).unwrap();
            assert_eq!(received.block.is_some(), found, "{before}");
            if found {
                assert_eq!(received.format(false).unwrap(), Format::Sequential);
                assert_eq!(message_of(&mut received), message);
            } else {
                // Taken as it is, and as an unordered message unless asked.
                assert_eq!(received.format(false).unwrap(), Format::Unordered);
                assert_eq!(message_of(&mut received), input.as_bytes());
                assert_eq!(received.stated_offset().unwrap(), Some(0x0a78_0a78));
                assert!(received.unlabelled_text().contains("The input is text"));
            }
        }
        // Too short to state an offset.
        std::fs::write(&path, [1, 2, 3]).unwrap();
        let mut received = receive(Input::open(Some(&path)).unwrap()).unwrap();
        assert_eq!(received.stated_offset().unwrap(), None);
    }

    #[test]
    fn a_block_states_its_format_in_its_first_byte() {
        assert_eq!(stated_by(Some(1)).unwrap(), Format::Unordered);
        assert_eq!(stated_by(Some(2)).unwrap(), Format::Sequential);
        for code in [0, 3, b'1', 0x80, 0xFF] {
            let err = stated_by(Some(code)).unwrap_err().to_string();
            let said = format!("its first byte is {code}, not 1 (unordered) or 2 (sequential)");
            assert!(err.contains(&said), "{err}");
        }
        let err = stated_by(None).unwrap_err().to_string();
        assert!(err.contains("the block is empty"), "{err}");
    }
}
