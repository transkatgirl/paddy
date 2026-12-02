use super::crypt::{Output, ResolvedKey, read_input};
use crate::armor;
use crate::cli::DecryptArgs;
use crate::label::{self, Armor, Label};
use crate::message::{self, Format, Placed, Span, Unplaced, cell_offset};
use crate::pad::{Destroyed, KeyFile, MessagePad, NoRoom, xor_in_place};
use crate::paper::Paper;
use crate::store::KeyKind;
use crate::ui::{self, plural};
use anyhow::{Context, Result, anyhow, bail};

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

/// The decoded input to `decrypt`.
struct Received {
    /// From a block: the format code, then the sealed message (see
    /// [`Received::message`]). Otherwise the sealed message alone. A paper
    /// block yields only its most likely reading; no alternatives are tried.
    contents: Vec<u8>,
    paper: Option<Paper>,
    /// `None` if the input had no block (see [`label::find_block`]) and is
    /// taken as a raw message.
    block: Option<Label>,
}

impl Received {
    /// Returns the message's format and the sealed message. A block states
    /// the format in its first byte (see [`Format::stated_in`]); raw input
    /// has the one the command line implies (`wants_sequential`).
    ///
    /// Errors if a block is empty or its first byte isn't a format code.
    fn message(&self, wants_sequential: bool) -> Result<(Format, &[u8])> {
        match self.block {
            Some(_) => Format::stated_in(&self.contents),
            None => Ok((Format::sequential_if(wants_sequential), &self.contents)),
        }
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
    fn unlabelled_text(&self) -> String {
        let is_text = |text: &str| {
            let laid_out = |c: char| !c.is_control() || c.is_whitespace();
            !text.trim().is_empty() && text.chars().all(laid_out)
        };
        if self.block.is_some() || !std::str::from_utf8(&self.contents).is_ok_and(is_text) {
            return String::new();
        }
        format!(
            ". The input is text with no `--- BEGIN PADDY ... ---` line in its first {} bytes, \
             so it was read as a binary message",
            label::BLOCK_SEARCH_LEN
        )
    }
}

/// Decodes `input` from a block, if it has one (see [`label::find_block`]);
/// otherwise takes it as a raw message.
fn receive(input: Vec<u8>) -> Result<Received> {
    let Some((label, line_no, rest)) = label::find_block(&input) else {
        return Ok(Received {
            contents: input,
            paper: None,
            block: None,
        });
    };
    let (contents, paper) = match label {
        Label::Paper => {
            let paper = Paper::read(rest, line_no)?;
            (paper.message().to_vec(), Some(paper))
        }
        Label::Armor(Armor::Message) => {
            let mut contents = Vec::new();
            // Whether the block had a checksum (the return value) is
            // ignored: the tag authenticates the message either way.
            armor::decode_body(Armor::Message, rest, line_no, &mut contents)?;
            (contents, None)
        }
        Label::Armor(Armor::Key) => bail!("input is a {label} block, not a message"),
    };
    Ok(Received {
        contents,
        paper,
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

/// Why a message can't be decrypted at the cell where [`try_at`] tried it. It
/// may still be authentic elsewhere in the key.
enum Refusal {
    /// It would run past the end of the largest possible key. The error is
    /// from [`Span::new`].
    PastAnyKey(anyhow::Error),
    NoRoom(NoRoom),
    /// The first cell of this span is destroyed, and with it the MAC key, so
    /// the tag can't be checked. (A message that authenticates but has lost
    /// later pad is an error instead: see [`decrypted_before_error`].)
    PadGone(Span),
    /// The MAC key is intact and the tag doesn't verify, whatever the state
    /// of the rest of the pad.
    NotAuthentic,
}

impl Refusal {
    /// The error for a message refused where it was tried first. With
    /// `full_scan` it goes into the warning that precedes the scan (see
    /// [`find_authentic`]), so the `--full-scan` hint is left out.
    fn into_error(self, start: Start, full_scan: bool) -> anyhow::Error {
        let destroyed = |span: Span| Destroyed { cell: span.cell() };
        match (self, start) {
            (Refusal::PastAnyKey(past), _) => past,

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

            // Pad is only destroyed behind the receiver's place, never at it.
            (Refusal::PadGone(span), Start::Expected(_)) => anyhow!(
                "{destroyed}, and that is where the next sequential message is expected, so \
                 this key has lost its place: {hint}",
                destroyed = destroyed(span),
                hint = resync_hint(full_scan),
            ),
            // Can't claim it was decrypted before: with the MAC key gone, a
            // replay is indistinguishable from junk or a forgery.
            (Refusal::PadGone(span), Start::Stated(_)) => anyhow!(
                "{destroyed}, so this message can't be authenticated or decrypted. If it is \
                 authentic, it or a copy of it was decrypted before, which erased the pad",
                destroyed = destroyed(span),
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

fn decrypt_body(placed: &Placed, pad: MessagePad) -> Vec<u8> {
    let mut body = placed.ciphertext().to_vec();
    xor_in_place(&mut body, &pad.body);
    body
}

/// An authenticated message, placed where it is authentic, with its pad.
type Found<'a> = (Placed<'a>, MessagePad);

/// The error for a message that couldn't be authenticated (see [`Refusal`]
/// and [`not_found`]). A distinct type so that [`run`] adds its misreading
/// hints to this and not to the other errors of [`find_authentic`]: an
/// unreadable key, or an authentic message that was decrypted before.
struct Unauthenticated(anyhow::Error);

/// Decrypts a message:
///
/// 1. Decode the input and split the message, which gives the cell to try
///    first: the one an unordered message states, else `--offset`, else the
///    recorded place (stored keys only).
/// 2. Authenticate it (see [`find_authentic`]). Until then nothing in it is
///    trusted, decrypted or output, and the record and all usable pad are
///    left untouched.
/// 3. Decrypt and write the output, advance the record, destroy the pad, in
///    that order.
pub fn run(args: DecryptArgs) -> Result<()> {
    let key = ResolvedKey::resolve(args.key, KeyKind::Recv)?;
    // `--offset`, as a cell number.
    let given = args.offset;
    let input = read_input(args.input.as_deref())?;
    let received = receive(input)?;

    // Adds the misreading hints to any error for a message that couldn't be
    // authenticated, not only a bad tag: misread paper or unlabelled text is
    // as likely to fail on its format byte, its length or its stated offset.
    let unauthenticated = |error: anyhow::Error| {
        anyhow!(
            "{error:#}{}{}",
            received.suspicion(),
            received.unlabelled_text()
        )
    };

    let wants_sequential = args.sequential || given.is_some();
    let (format, sealed) = received
        .message(wants_sequential)
        .map_err(unauthenticated)?;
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

    let split = match format {
        Format::Unordered => {
            Unplaced::unordered(sealed).map(|(unplaced, cell)| (unplaced, Start::Stated(cell)))
        }
        Format::Sequential => {
            let start = match (given, place) {
                (Some(cell), _) => Start::Stated(cell),
                (None, Some(cell)) => Start::Expected(cell),
                (None, None) => bail!(
                    "a key file has no record of what has been received, so a sequential \
                     message needs --offset (0 for the first message sent with the key). With \
                     --full-scan, that is only where the search starts. Import the key to have \
                     its offset tracked"
                ),
            };
            Unplaced::sequential(sealed).map(|unplaced| (unplaced, start))
        }
    };
    let (unplaced, start) = split.map_err(unauthenticated)?;
    // Stays open, and so locked, until the pad is destroyed.
    let mut key_file = KeyFile::open(&key.path)?;
    let (placed, pad) = find_authentic(&mut key_file, &unplaced, start, args.full_scan)?
        .map_err(|Unauthenticated(error)| unauthenticated(error))?;
    let span = placed.span();

    let body = decrypt_body(&placed, pad);
    let data = message::parse_body(&body)?;

    // Intact pad between the place and this message was spent on messages
    // that haven't arrived (the sender uses pad in order). The place is about
    // to move past it, so this is the last chance to warn.
    if let Some(place) = place
        && let Some(missing) = missing_before(&mut key_file, place, span.cell())?
    {
        ui::warn(missing);
    }

    // Write the output before advancing the record or destroying the pad, so
    // that a failed write can be retried. Synced (`secret`), as the pad is
    // about to go.
    Output::open(args.output.as_deref(), true, &key_file)?.write(data)?;

    // Moves the place to just past this message, unless it is already
    // further on. This is how an unordered message, or one that `--full-scan`
    // found, resynchronizes a receiver that fell behind the sender.
    if let Some((keys, name)) = &mut record {
        keys.advance(KeyKind::Recv, name, span.end_cell())?;
    }

    // Destroy the pad last, so that the record never points at destroyed
    // pad. A crash between the two leaves the pad intact behind the record:
    // decrypting the message again (a sequential one with `--offset` or
    // `--full-scan`) destroys it.
    key_file.destroy_message_pad(span).with_context(|| {
        format!(
            "the message was decrypted, but the pad that it used in {} could not be erased \
             (decrypting the message again finishes erasing it)",
            key_file.path().display()
        )
    })?;
    drop(record);

    Ok(())
}

/// Authenticates `message` at `start` (see [`try_at`]) and returns it placed
/// there with its pad. With `full_scan`, a message refused there is then
/// tried at every other cell (see [`scan`]), after a warning.
///
/// Without `full_scan` the tag is checked against at most one MAC key, so a
/// forgery gets one attempt (see "Authentication is bounded" in the README). A
/// sequential message is not retried one message back: where that is depends
/// on the message's length, which a forger chooses.
///
/// The inner `Err` is a message that couldn't be authenticated. The outer
/// one is anything else: an unreadable key, or an authentic message whose
/// pad is partly destroyed.
fn find_authentic<'a>(
    key: &mut KeyFile,
    message: &Unplaced<'a>,
    start: Start,
    full_scan: bool,
) -> Result<Result<Found<'a>, Unauthenticated>> {
    let origin = start.cell();
    let refusal = match try_at(key, message, origin)? {
        Ok(found) => return Ok(Ok(found)),
        Err(refusal) => refusal,
    };
    let cleanup = finish_destroying(key, &refusal);
    let error = refusal.into_error(start, full_scan);
    let error = anyhow!("{error:#}{cleanup}");
    if !full_scan {
        return Ok(Err(Unauthenticated(error)));
    }

    ui::warn(format!(
        "this message can't be decrypted at offset {origin}: {error:#}. --full-scan now tries \
         it at every other offset that still has its pad, the nearest first",
        origin = cell_offset(origin),
    ));
    match scan(key, message, origin)? {
        Ok((placed, pad)) => {
            ui::warn(format!(
                "this message is authentic at offset {found}, not at offset {origin}: it is \
                 decrypted there",
                found = placed.span().offset(),
                origin = cell_offset(origin),
            ));
            Ok(Ok((placed, pad)))
        }
        // The first refusal isn't repeated: it was in the warning.
        Err(not_found) => Ok(Err(not_found)),
    }
}

/// Finishes what an interrupted [`KeyFile::destroy_message_pad`] may have
/// left, for a message refused with [`Refusal::PadGone`] where it was tried
/// first: zeroes the cells of its span that have already lost their MAC
/// bytes. Returns the [`cleanup_note`]. Does nothing for any other refusal.
///
/// Safe for an unauthenticated message: it removes no usable pad (see
/// [`KeyFile::zero_half_destroyed_cells`]). Not done during [`scan`], which
/// writes nothing to cells where the message isn't authentic.
fn finish_destroying(key: &mut KeyFile, refusal: &Refusal) -> String {
    let Refusal::PadGone(span) = refusal else {
        return String::new();
    };
    let finished = key.zero_half_destroyed_cells(*span).map(|cells| cells > 0);
    cleanup_note(finished)
}

/// Tries `message` at `cell`: returns it placed there with its pad if it is
/// authentic there. Every attempt goes through here. Only the MAC key is read
/// (see [`KeyFile::surviving_mac_key`]) until the tag has verified.
///
/// The inner `Err` (see [`Refusal`]) writes nothing to the key, and the
/// message may be authentic elsewhere. The outer `Err` is an unreadable key,
/// or a message that is authentic here but has lost part of its pad: it was
/// decrypted before, so the rest of that pad is destroyed, which its tag
/// justifies (see [`decrypted_before_error`]).
fn try_at<'a>(
    key: &mut KeyFile,
    message: &Unplaced<'a>,
    cell: u32,
) -> Result<Result<Found<'a>, Refusal>> {
    let placed = match message.at(cell) {
        Ok(placed) => placed,
        Err(past) => return Ok(Err(Refusal::PastAnyKey(past))),
    };
    let span = placed.span();
    if let Err(no_room) = key.room_for(span) {
        return Ok(Err(Refusal::NoRoom(no_room)));
    }
    let Some(mac_key) = key.surviving_mac_key(span)? else {
        return Ok(Err(Refusal::PadGone(span)));
    };

    // Authenticate before decrypting or changing any state: otherwise junk
    // input could advance the stored offset or destroy pad.
    if !placed.is_authentic(&mac_key) {
        return Ok(Err(Refusal::NotAuthentic));
    }
    match key.read_message_pad(span)? {
        Ok(pad) => Ok(Ok((placed, pad))),
        // Authentic, with a later cell destroyed: an interrupted destruction.
        // At least the MAC key is left to destroy, hence always `true`.
        Err(destroyed) => {
            let finished = key.destroy_message_pad(span).map(|()| true);
            let cleanup = cleanup_note(finished);
            Err(decrypted_before_error(span.cell(), &destroyed, &cleanup))
        }
    }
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

/// `--full-scan`: tries `message` (see [`try_at`]) at every cell but `origin`
/// where the key has room for it, nearest first (see
/// [`KeyFile::starts_around`]), skipping cells whose MAC key is destroyed.
/// Writes nothing to a cell where the message isn't authentic.
///
/// The tag covers the offset, so the message is authentic at one cell at
/// most, whatever offset it states or the receiver expected. The cost is the
/// single attempt of [`find_authentic`]: each cell tried gives a forgery
/// another, under another MAC key.
fn scan<'a>(
    key: &mut KeyFile,
    message: &Unplaced<'a>,
    origin: u32,
) -> Result<Result<Found<'a>, Unauthenticated>> {
    let mut tried = 0;
    for cell in key.starts_around(origin, message.cells()) {
        match try_at(key, message, cell)? {
            Ok(found) => return Ok(Ok(found)),
            Err(Refusal::NotAuthentic) => tried += 1,
            // No MAC key, so no tag check. (`starts_around` yields only
            // cells with room, so the other two don't occur.)
            Err(Refusal::PadGone(_) | Refusal::NoRoom(_) | Refusal::PastAnyKey(_)) => {}
        }
    }
    Ok(Err(not_found(tried)))
}

/// Returns a warning if any pad between `place` and an authentic message at
/// `cell` is intact: messages sent before this one haven't been received.
/// Received cells are known by their destroyed pad, so a stale `place` (a
/// lost `keys.toml`, say) raises no false warning.
fn missing_before(key: &mut KeyFile, place: u32, cell: u32) -> Result<Option<String>> {
    let Some((first, cells)) = key.intact_cells(place, cell)? else {
        return Ok(None);
    };
    let (offset, first) = (cell_offset(cell), cell_offset(first));
    Ok(Some(format!(
        "this message starts at offset {offset}, past {cells} {cell} of pad (the first at \
         offset {first}) that {is} still unused: up to {cells} {message} sent before this one \
         {has} not arrived. Any that never arrive were lost or held back. A sequential message \
         among them needs --offset or --full-scan when it arrives",
        cell = plural(cells, "cell", "cells"),
        is = plural(cells, "is", "are"),
        message = plural(cells, "message", "messages"),
        has = plural(cells, "has", "have"),
    )))
}

/// Error-message suffix on finishing an interrupted pad destruction.
/// `finished` is whether anything was left to destroy. Must not claim that
/// the message was decrypted before: that is known only of one that
/// authenticates.
fn cleanup_note(finished: Result<bool>) -> String {
    match finished {
        Ok(false) => String::new(),
        Ok(true) => ". An earlier run was interrupted while erasing the pad there, and what \
                     was left of it has now been erased"
            .to_string(),
        Err(e) => format!(". What is left of the pad there could not be erased: {e:#}"),
    }
}

/// The error for a message that is authentic at `cell` but has lost pad
/// (`destroyed`), so was decrypted before. `finished` is the
/// [`cleanup_note`]. No `--full-scan` hint: the tag covers the offset, so
/// there is nowhere else to look.
fn decrypted_before_error(cell: u32, destroyed: &Destroyed, finished: &str) -> anyhow::Error {
    anyhow!(
        "this message is authentic at offset {offset}, but {destroyed}, so it can't be \
         decrypted: it or a copy of it was decrypted before, which erased the pad{finished}",
        offset = cell_offset(cell)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{EncryptArgs, parse_offset};
    use crate::commands::encrypt;
    use crate::mac::{self, TAG_LEN};
    use crate::message::{CELL_BODY, CELL_LEN, Form, seal};
    use crate::store::KeyRef;
    use crate::testutil::{random_file, temp_path};
    use std::num::NonZeroU64;
    use std::path::Path;

    #[test]
    fn only_text_that_was_taken_as_it_is_is_said_to_be_text() {
        let as_it_is = |input: &[u8]| {
            let received = receive(input.to_vec()).unwrap();
            assert!(received.block.is_none() && received.paper.is_none());
            for (wants_sequential, format) in
                [(false, Format::Unordered), (true, Format::Sequential)]
            {
                assert_eq!(received.message(wants_sequential).unwrap(), (format, input));
            }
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

        let sealed = [7u8; 29];
        for format in [Format::Unordered, Format::Sequential] {
            let contents = [&[format.code()][..], &sealed].concat();
            let block = armor::encode(Armor::Message, &contents, false);
            let received = receive(block.into_bytes()).unwrap();
            assert_eq!(received.block, Some(Armor::Message.label()));
            assert!(received.paper.is_none());
            for wants_sequential in [false, true] {
                let found = received.message(wants_sequential).unwrap();
                assert_eq!(found, (format, &sealed[..]));
            }
            assert_eq!(received.unlabelled_text(), "");
        }
        // No format code: empty, 0, 3, and ASCII '1' (0x31, not the byte 1).
        for contents in [&[][..], &[0; 30], &[3; 30], b"1 is a digit here"] {
            let block = armor::encode(Armor::Message, contents, false);
            let received = receive(block.into_bytes()).unwrap();
            assert!(received.message(false).is_err(), "{contents:?}");
            assert_eq!(received.unlabelled_text(), "");
        }
        let key = armor::encode(Armor::Key, &[1; 30], true);
        let Err(err) = receive(key.into_bytes()) else {
            panic!("a key block was received as a message");
        };
        assert!(err.to_string().contains("not a message"), "{err}");
    }

    /// The result of [`try_at`] as a word, or its error message. With
    /// `first`, also runs [`finish_destroying`] and appends its note.
    fn outcome(path: &Path, message: &Unplaced<'_>, cell: u32, first: bool) -> String {
        let mut key = KeyFile::open(path).unwrap();
        match try_at(&mut key, message, cell) {
            Ok(Ok(_)) => "authentic".to_string(),
            Ok(Err(refusal)) => {
                let cleanup = match first {
                    true => finish_destroying(&mut key, &refusal),
                    false => String::new(),
                };
                let word = match refusal {
                    Refusal::PastAnyKey(_) => "unplaceable",
                    Refusal::NoRoom(_) => "out of reach",
                    Refusal::PadGone(_) => "pad gone",
                    Refusal::NotAuthentic => "not authentic",
                };
                format!("{word}{cleanup}")
            }
            Err(error) => format!("{error:#}"),
        }
    }

    #[test]
    fn only_an_authentic_message_has_the_rest_of_its_pad_destroyed() {
        let (path, pad) = random_file("decrypt-try-at", 5 * CELL_LEN + 100);
        let (cell, mac) = (CELL_LEN, mac::KEY_LEN);
        // Cells 1-3, sealed with the MAC key of cell 1.
        let ciphertext = vec![7u8; 2 * CELL_BODY + 1];
        let span = Span::new(1, ciphertext.len() as u64).unwrap();
        let mac_key: [u8; mac::KEY_LEN] = pad[cell..cell + mac].try_into().unwrap();
        let sent = seal(
            Format::Sequential,
            Form::Binary,
            span,
            &ciphertext,
            &mac_key,
        );
        let mut forged = sent.clone();
        forged[5] ^= 1;
        let at = |message: &[u8], cell: u32| {
            outcome(&path, &Unplaced::sequential(message).unwrap(), cell, false)
        };
        let first = |message: &[u8], cell: u32| {
            outcome(&path, &Unplaced::sequential(message).unwrap(), cell, true)
        };
        let key = || std::fs::read(&path).unwrap();
        let finished = "An earlier run was interrupted while erasing the pad there, and what was \
                        left of it has now been erased";

        for (message, cell, expected) in [
            (&sent, 1, "authentic"),
            (&sent, 0, "not authentic"),
            (&sent, 2, "not authentic"),
            (&forged, 1, "not authentic"),
        ] {
            assert_eq!(at(message, cell), expected, "cell {cell}");
            assert_eq!(first(message, cell), expected, "cell {cell}");
        }
        assert_eq!(key(), pad);

        // An interrupted destruction: only the last cell's MAC bytes zeroed.
        let mut interrupted = pad.clone();
        interrupted[3 * cell..3 * cell + mac].fill(0);
        std::fs::write(&path, &interrupted).unwrap();

        // Not authentic, so the half-destroyed cell is left alone, even on a
        // first try.
        for (message, cell) in [(&forged, 1), (&sent, 0), (&sent, 2)] {
            assert_eq!(first(message, cell), "not authentic", "cell {cell}");
            assert_eq!(key(), interrupted);
        }
        let err = first(&sent, 1);
        assert!(
            err.starts_with(
                "this message is authentic at offset 1024, but the pad at offset 3072 is erased \
                 (all zeros), so it can't be decrypted"
            ) && err.ends_with(finished),
            "{err}"
        );
        let after = key();
        assert_eq!(after[..cell], pad[..cell]);
        assert!(after[cell..4 * cell].iter().all(|&b| b == 0));
        assert_eq!(after[4 * cell..], pad[4 * cell..]);
        assert_eq!(first(&sent, 1), "pad gone");
        assert_eq!(first(&forged, 1), "pad gone");

        // Partly past the end of the key, wholly past it, and past the end
        // of any key.
        for (cell, expected) in [
            (4, "out of reach"),
            (6, "out of reach"),
            (u32::MAX - 2, "unplaceable"),
        ] {
            assert_eq!(first(&sent, cell), expected, "cell {cell}");
        }
        assert_eq!(key(), after);

        // Interrupted later: every MAC key gone, and the rest zeroed a cell
        // and a half in.
        let mut interrupted = pad.clone();
        for i in 1..4 {
            interrupted[i * cell..i * cell + mac].fill(0);
        }
        interrupted[cell..2 * cell + 500].fill(0);
        std::fs::write(&path, &interrupted).unwrap();
        // `try_at` alone, as in a scan, writes nothing.
        for message in [&sent, &forged] {
            assert_eq!(at(message, 1), "pad gone");
            assert_eq!(key(), interrupted);
        }
        // A first try finishes the half-destroyed cells of the span tried and
        // no others: cell 3 for a one-cell message, then the rest for the
        // forgery.
        let short = seal(
            Format::Sequential,
            Form::Binary,
            Span::new(3, 16).unwrap(),
            &[7; 16],
            &mac_key,
        );
        assert_eq!(first(&short, 3), format!("pad gone. {finished}"));
        let mut left = interrupted.clone();
        left[3 * cell..4 * cell].fill(0);
        assert_eq!(key(), left);
        assert_eq!(first(&forged, 1), format!("pad gone. {finished}"));
        assert_eq!(key(), after);
        assert_eq!(first(&forged, 1), "pad gone");
    }

    /// The attack the cell layout exists to stop. Null padding XORed with pad
    /// is the pad itself, so anyone who sees a short message knows the pad
    /// bytes under its padding. If a message could start in those bytes, they
    /// would be its MAC key, and a valid tag could be forged for anything.
    #[test]
    fn known_pad_cannot_authenticate_a_forgery() {
        let dir = temp_path("crypt-forgery");
        std::fs::create_dir_all(&dir).unwrap();
        let path = |name: &str| dir.join(name);
        let mut pad = vec![0u8; 4 * CELL_LEN];
        getrandom::fill(&mut pad).unwrap();
        // Two copies: encrypting destroys the message's pad in the sender's.
        for copy in ["send", "recv"] {
            std::fs::write(path(copy), &pad).unwrap();
        }
        std::fs::write(path("msg"), b"hello bob").unwrap();

        encrypt::run(EncryptArgs {
            key: KeyRef::Path(path("send")),
            input: Some(path("msg")),
            armor: false,
            checksum: false,
            paper: false,
            // 95 null bytes: room for a MAC key and a forgery's pad. The
            // default padding, to 64 bytes, would leave only 31.
            padding: NonZeroU64::new(128),
            offset: Some(0),
            sequential: false,
            output: Some(path("enc")),
        })
        .unwrap();
        let enc = std::fs::read(path("enc")).unwrap();
        assert_eq!(enc.len(), 128);

        // What an eavesdropper learns from the ciphertext alone.
        let body = &enc[4..enc.len() - TAG_LEN];
        let known = &body[4 + 9..]; // after the length and "hello bob"
        let known_at = mac::KEY_LEN + 4 + 9;
        assert_eq!(known, &pad[known_at..known_at + known.len()]);

        // A forgery encrypted with those bytes, and tagged with the first of
        // them as its MAC key.
        let (mac_key, enc_pad) = known.split_at(mac::KEY_LEN);
        let mac_key = mac_key.try_into().unwrap();
        let mut forged_body = 4u32.to_le_bytes().to_vec();
        forged_body.extend_from_slice(b"evil");
        xor_in_place(&mut forged_body, &enc_pad[..8]);

        let decrypt = |input: &str, offset: Option<u32>| {
            run(DecryptArgs {
                key: KeyRef::Path(path("recv")),
                input: Some(path(input)),
                offset,
                sequential: offset.is_some(),
                full_scan: false,
                output: Some(path("out")),
            })
        };

        // An unordered message can't state that offset, which counts cells.
        // The nearest it gets is the cell those bytes are in, whose MAC key
        // is at its start, where nobody has seen it.
        let tag = message::tag(mac_key, Format::Unordered, 0, &forged_body);
        let forged = [&0u32.to_le_bytes()[..], &forged_body, &tag].concat();
        std::fs::write(path("forged"), forged).unwrap();
        let err = decrypt("forged", None).unwrap_err().to_string();
        assert!(err.contains("failed authentication"), "{err}");
        assert!(!path("out").exists(), "forged message produced output");

        // Nor can a receiver be talked into giving it for a sequential
        // message: `--offset` is refused unless it is a cell boundary. Again
        // the nearest is the cell those bytes are in.
        let err = parse_offset(&known_at.to_string()).unwrap_err();
        assert!(err.contains("is not a multiple of 1024 bytes"), "{err}");
        let tag = message::tag(mac_key, Format::Sequential, 0, &forged_body);
        std::fs::write(path("forged"), [&forged_body[..], &tag].concat()).unwrap();
        let err = decrypt("forged", Some(0)).unwrap_err().to_string();
        assert!(err.contains("failed authentication"), "{err}");
        assert!(!path("out").exists(), "forged message produced output");

        decrypt("enc", None).unwrap();
        assert_eq!(std::fs::read(path("out")).unwrap(), b"hello bob");
    }
}
