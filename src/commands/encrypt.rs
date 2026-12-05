use super::crypt::{Input, Output, ResolvedKey, format_of};
use crate::armor::{self, ArmorWriter};
use crate::cli::EncryptArgs;
use crate::interrupt;
use crate::label::Armor;
use crate::pad::{KeyFile, cell_offset, erased_at};
use crate::paper;
use crate::store::KeyKind;
use crate::ui;
use anyhow::{Context, Result, anyhow, bail};
use paddy_core::{Error, Format, MAX_DATA_LEN, Padding};
use std::io::{self, BufWriter, Write};
use std::num::NonZeroU64;

#[derive(Clone, Copy)]
enum Encoding {
    Binary,
    Armor { checksum: bool },
    Paper,
}

/// Size of the format's code, which precedes a message as text.
const CODE_LEN: u64 = 1;

impl Encoding {
    /// The number of bytes that a text block holds a multiple of: a base64
    /// group (so no `=` padding) or a paper line. `None` for binary.
    fn multiple(self) -> Option<u64> {
        match self {
            Encoding::Binary => None,
            Encoding::Armor { .. } => Some(armor::GROUP_BYTES as u64),
            Encoding::Paper => Some(paper::LINE_BYTES as u64),
        }
    }
}

/// A message on its way to the output, in an [`Encoding`]. It is written as
/// it comes, so that it needn't fit in memory: only a paper block, which is
/// small, is held back to be laid out whole.
///
/// Nothing is written before the first of the message, so a message that
/// isn't encrypted leaves the output as it was.
struct Encoder<'a> {
    /// The format's code, which precedes a message as text, until it is
    /// written.
    code: Option<u8>,
    /// The number of bytes that were encoded: the code and the message.
    len: u64,
    to: Encoded<'a>,
}

enum Encoded<'a> {
    Binary(&'a mut Output),
    /// Buffered: a block is written a line at a time.
    Armor(ArmorWriter<BufWriter<&'a mut Output>>),
    /// With what there is of the message so far.
    Paper(&'a mut Output, Vec<u8>),
}

impl<'a> Encoder<'a> {
    fn new(encoding: Encoding, format: Format, output: &'a mut Output) -> Encoder<'a> {
        let code = encoding.multiple().map(|_| format as u8);
        let to = match encoding {
            Encoding::Binary => Encoded::Binary(output),
            Encoding::Armor { checksum } => Encoded::Armor(ArmorWriter::new(
                BufWriter::new(output),
                Armor::Message,
                checksum,
            )),
            Encoding::Paper => Encoded::Paper(output, Vec::new()),
        };
        Encoder { code, len: 0, to }
    }

    /// Writes what follows the message in a block of text, or the whole of a
    /// paper block. Returns the number of bytes that were encoded, which
    /// must be what [`fill`] gave. The message's pad is spent by now, so a
    /// failure here is one to write the message out (see [`failure`]).
    fn finish(self) -> io::Result<u64> {
        match self.to {
            Encoded::Binary(_) => {}
            Encoded::Armor(block) => {
                block.finish()?;
            }
            Encoded::Paper(output, message) => {
                output.write_all(paper::encode(&message).as_bytes())?;
                output.flush()?;
            }
        }
        Ok(self.len)
    }
}

impl Write for Encoder<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let code = self.code.take();
        for part in [code.as_slice(), buf] {
            match &mut self.to {
                Encoded::Binary(output) => output.write_all(part)?,
                Encoded::Armor(block) => block.write_all(part)?,
                Encoded::Paper(_, message) => message.extend_from_slice(part),
            }
            self.len += part.len() as u64;
        }
        Ok(buf.len())
    }

    /// A block of text isn't whole yet: [`Encoder::finish`] flushes it.
    fn flush(&mut self) -> io::Result<()> {
        match &mut self.to {
            Encoded::Binary(output) => output.flush(),
            Encoded::Armor(_) | Encoded::Paper(..) => Ok(()),
        }
    }
}

/// The padding to encrypt `data_len` bytes with so that `encoding` can take
/// the result, and the length of that result.
///
/// Binary is the message as `padding` pads it. As text, a message is
/// preceded by its format's code, which a block states (see `decrypt`), and
/// its padding is extended until the two together are a whole number of
/// groups or lines. `padding` rounds the message alone: the code only counts
/// towards the extension.
///
/// The extension is asked for as a block of exactly the message's length: a
/// block that is no shorter than a message is what the message is padded to.
fn fill(
    data_len: u64,
    format: Format,
    padding: Padding,
    encoding: Encoding,
) -> Result<(Padding, u64)> {
    let too_large = || {
        if data_len > MAX_DATA_LEN {
            anyhow!(
                "message is too large: {data_len} bytes of data, and the limit is {MAX_DATA_LEN}"
            )
        } else {
            anyhow!("message is too large")
        }
    };
    let message_len = format
        .message_len(data_len, padding)
        .map_err(|_| too_large())?;
    let Some(multiple) = encoding.multiple() else {
        return Ok((padding, message_len));
    };
    let written_len = message_len
        .checked_add(CODE_LEN)
        .and_then(|len| len.checked_next_multiple_of(multiple))
        .ok_or_else(too_large)?;
    let block = NonZeroU64::new(written_len - CODE_LEN).expect("a message is never empty");
    Ok((Padding::Block(block), written_len))
}

/// Encrypts a message:
///
/// 1. Open the input, and work out where in the key the message goes: at
///    `--offset`, else at the recorded offset (stored keys only).
/// 2. Encrypt it there, which erases its pad from the key and writes the
///    message, a part at a time (see `paddy_core::Pad::encrypt`). Until the
///    pad starts to be erased, a failure costs nothing.
/// 3. Record the new offset.
pub fn run(args: EncryptArgs) -> Result<()> {
    let key = ResolvedKey::resolve(args.key, KeyKind::Send)?;
    // `--offset`, as a cell number.
    let given = args.offset;
    // Checked before reading input, which may be typed interactively.
    if given.is_none() && key.stored.is_none() {
        bail!(
            "a key file has no record of what is used, so --offset is required (0 for a key \
             that has never been used). Pad that is used twice exposes both messages. Import \
             the key to have its usage tracked"
        );
    }
    let format = format_of(args.sequential);
    let encoding = match (args.armor, args.paper) {
        (_, true) => Encoding::Paper,
        (true, false) => Encoding::Armor {
            checksum: args.checksum,
        },
        (false, false) => Encoding::Binary,
    };
    let mut input = Input::open(args.input.as_deref())?;
    let padding = args.padding.map_or(Padding::Padme, Padding::Block);
    let (padding, written_len) = fill(input.size(), format, padding, encoding)?;
    if let Encoding::Paper = encoding
        && written_len > paper::MAX_LEN as u64
    {
        bail!(
            "message is too long for paper: it takes {written_len} bytes with its format byte, \
             padding and tag, and the limit is {}",
            paper::MAX_LEN
        );
    }

    // Both locks are held until the pad is erased and the offset saved, so
    // that concurrent runs can't use the same pad. A bare key file has only
    // its own lock.
    let mut record = key.lock_record()?;
    let mut key_file = KeyFile::open(&key.path)?;

    let cell = match (&record, given) {
        (Some((keys, name)), Some(cell)) => {
            let offset = cell_offset(cell);
            match keys.get(KeyKind::Send, name) {
                Some(used) if cell < used => ui::warn(format!(
                    "--offset {offset} is before this key's next unused offset ({used}): pad \
                     that is used twice exposes both messages",
                    used = cell_offset(used)
                )),
                Some(used) => ui::warn(format!(
                    "--offset {offset} is used instead of this key's next unused offset \
                     ({used}), which moves to the end of this message",
                    used = cell_offset(used)
                )),
                None => ui::warn(format!(
                    "this key had no offset on record: it is recorded from --offset {offset}"
                )),
            }
            cell
        }
        (Some((keys, name)), None) => match keys.get(KeyKind::Send, name) {
            Some(used) => used,
            // Never treated as unused: keys.toml may have been lost or
            // damaged, and starting over at 0 would reuse pad.
            None => bail!(
                "{user}:{name} has no entry under [send] in {path}, so its next unused offset \
                 is unknown. If the key has never been used, add `{name} = 0` with `paddy keys \
                 {user} edit`. Otherwise give the offset with --offset",
                user = keys.contact().name,
                path = keys.contact().keys_path().display(),
            ),
        },
        (None, given) => given.expect("a key file is only used with --offset"),
    };

    // Once the pad is erased it is spent whether or not the message gets
    // out, so surface a bad output path first.
    let mut output = Output::open(args.output.as_deref(), false, &key_file)?;
    // Written over while it is read, the data would be lost with its pad.
    if output.replaces(&input) {
        input.load()?;
    }

    // The message is written as it is encrypted, so that it needn't fit in
    // memory: the pad of each part is erased by the time that part exists
    // outside this process.
    let pad = &mut key_file.pad;
    pad.offset = cell;
    let mut encoder = Encoder::new(encoding, format, &mut output);
    // Ctrl-C is put off from when the pad starts to be erased: stopping
    // partway through the message would cost both. Until then it has only
    // been checked that the message can be encrypted, which changes nothing.
    let encrypted = pad
        .encrypt_with(&mut input, &mut encoder, format, padding, interrupt::hold)
        .and_then(|()| encoder.finish().map_err(Error::Output));

    // From when the pad starts to be erased it is spent, whatever happens
    // next, and the offset is past the message: record it.
    let end = pad.offset;
    let spent = end != cell;
    let recorded = match &mut record {
        Some((keys, name)) if spent => keys.advance(KeyKind::Send, name, end),
        _ => Ok(()),
    };
    let next = cell_offset(end);
    let written = match encrypted {
        Ok(written) => written,
        Err(error) => {
            // Only where the record sent this message can the record be
            // behind.
            let from_record = given.is_none();
            let key = &mut key_file;
            let failed = failure(error, key, &input, &output, cell, from_record);
            // The record is only written once the pad is spent, so the
            // message is lost either way: say both.
            return Err(match recorded {
                Ok(()) => failed,
                Err(unrecorded) => anyhow!(
                    "{failed:#}. Nor could this key's new offset be recorded ({unrecorded:#}): \
                     the next message needs --offset {next}"
                ),
            });
        }
    };
    assert_eq!(
        written, written_len,
        "the message isn't as long as it was padded to be"
    );
    recorded.with_context(|| {
        format!(
            "the message was written, but this key's new offset could not be recorded: the \
             next message needs --offset {next}"
        )
    })
}

/// The error for a message that `paddy_core` didn't encrypt at `cell` of
/// `key`, or not all of it.
fn failure(
    error: Error,
    key: &mut KeyFile,
    input: &Input,
    output: &Output,
    cell: u32,
    from_record: bool,
) -> anyhow::Error {
    let path = key.path().display().to_string();
    // A message is written as it is encrypted, so one that fails once its
    // pad is spent may be there in part.
    let spent = key.pad.offset != cell;
    let unfinished = |error: anyhow::Error| {
        if spent {
            error.context("this message's pad is spent, but it was not written in full")
        } else {
            error
        }
    };
    match error {
        Error::Erased { cell: gone } => {
            let destroyed = erased_at(gone);
            if !from_record {
                anyhow!("{destroyed}: an earlier message used it, so it can't encrypt another")
            } else if gone == cell {
                let next = unused_after(key, gone);
                anyhow!(
                    "{destroyed}: an earlier message used it, so it can't encrypt another. This \
                     key's recorded offset is behind what it has used, as an interrupted run can \
                     leave it: {next}"
                )
            } else {
                // The pad at the record is whole, so nothing was sent with
                // the pad that is erased after it: a run was cut off as it
                // began to erase the pad of a message that it never wrote.
                let next = unused_after(key, gone);
                anyhow!(
                    "{destroyed}, and this message would reach it from this key's recorded \
                     offset ({offset}). An interrupted run can leave pad erased past the \
                     recorded offset: {next}",
                    offset = cell_offset(cell)
                )
            }
        }
        Error::NoRoom {
            cell,
            cells,
            pad_cells,
        } => key.no_room(cell, cells, pad_cells).into(),
        Error::Erase(e) => anyhow!(e).context(format!(
            "could not erase the pad that this message used in {path} (the message was not \
             written{})",
            if output.begun() { " in full" } else { "" }
        )),
        Error::Pad(e) => unfinished(anyhow!(e).context(format!("could not read key {path}"))),
        Error::Input(e) => unfinished(input.error(e)),
        // Nothing is written until the pad is spent.
        Error::Output(e) => unfinished(output.error(e)),
        other => anyhow!(other),
    }
}

/// Error-message text on where to go on, for a message that the recorded
/// offset sent into pad that is erased at `gone`. A run that was cut off
/// leaves that: between erasing a message's pad and recording it, which
/// erases the pad at the record, or as it began to erase the pad, which
/// erases pad after the record (see `paddy_core`).
///
/// The first cell that still has its pad is safe to name: erased pad is
/// what has been used, and it is refused wherever a message runs into it.
fn unused_after(key: &mut KeyFile, gone: u32) -> String {
    match key.first_intact_cell(gone) {
        Ok(Some(next)) => format!(
            "continue from the next pad that is unused with --offset {}",
            cell_offset(next)
        ),
        Ok(None) => "no unused pad is left after it".to_string(),
        Err(_) => "continue from a later offset with --offset".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(len: u64) -> Padding {
        Padding::Block(NonZeroU64::new(len).unwrap())
    }

    #[test]
    fn padding_fills_out_a_message_as_text() {
        let armor = Encoding::Armor { checksum: false };
        assert_eq!(armor.multiple(), Some(3));
        assert_eq!(Encoding::Paper.multiple(), Some(10));

        for format in [Format::Unordered, Format::Sequential] {
            for padding in [Padding::Padme, block(1), block(64), block(100)] {
                for len in (0..300).chain([1000, 2047, 2048, 2049, 5000]) {
                    let padded = format.message_len(len, padding).unwrap();
                    let binary = fill(len, format, padding, Encoding::Binary).unwrap();
                    assert_eq!(binary, (padding, padded));

                    for encoding in [armor, Encoding::Paper] {
                        let multiple = encoding.multiple().unwrap();
                        let (filled, written_len) = fill(len, format, padding, encoding).unwrap();
                        // The code isn't part of what `padding` rounds up:
                        // it comes on top, and then the extension.
                        assert_eq!(written_len, (padded + 1).next_multiple_of(multiple));
                        // The message is exactly what is left for it.
                        assert_eq!(format.message_len(len, filled).unwrap(), written_len - 1);
                    }
                }
            }
        }
        // 100 bytes of data are padded to 128 in either format, and need 1
        // more to be 130 with the code.
        for format in [Format::Unordered, Format::Sequential] {
            let (filled, written_len) = fill(100, format, Padding::Padme, Encoding::Paper).unwrap();
            assert_eq!((filled, written_len), (block(129), 130));
        }
        // Unpadded, a sequential message of 99 bytes of data is 119 bytes,
        // and needs no extension.
        let unpadded = fill(99, Format::Sequential, block(1), Encoding::Paper).unwrap();
        assert_eq!(unpadded, (block(119), 120));

        // Nothing is allocated, however large the message.
        let (_, written_len) =
            fill(MAX_DATA_LEN, Format::Unordered, Padding::Padme, armor).unwrap();
        assert_eq!(
            written_len,
            ((1u64 << 32) + (1 << 26) + 1).next_multiple_of(3)
        );
        let err = fill(MAX_DATA_LEN + 1, Format::Unordered, Padding::Padme, armor).unwrap_err();
        assert!(err.to_string().contains("the limit is 4294967295"), "{err}");
        // A length of `u64::MAX` leaves no room for the code.
        assert!(fill(0, Format::Unordered, block(u64::MAX), Encoding::Binary).is_ok());
        assert!(fill(0, Format::Unordered, block(u64::MAX), armor).is_err());
    }
}
