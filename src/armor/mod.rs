//! Armor (`--armor`): base64 (see `base64`) between BEGIN/END lines (see
//! `label`), with an optional checksum line (see `crc32`) after the data.
//!
//! ```text
//! --- BEGIN PADDY KEY ---
//! <64 characters per line>
//! --- CHECKSUM 9EF61F95 ---
//! --- END PADDY KEY ---
//! ```
//!
//! A full line encodes 48 bytes, i.e. whole base64 groups, so data of any
//! size streams a line at a time.
//!
//! The data is opaque here: a key as it is, or a message preceded by its
//! format byte (see `commands::encrypt`).
//!
//! Only a leading `--- ` distinguishes a label from data (base64 has no
//! spaces), and a paper block's body is all valid base64 characters. So the
//! caller that found the BEGIN line tells [`decode_body`] which kind of
//! base64 block it is, and a BEGIN line inside a block is an error.
//!
//! The checksum is of the decoded data. The writer chooses whether to state
//! it, and the reader checks the data against it if it is there.
//!
//! The commands that write a key block state it by default: nothing else
//! detects a miscopied key. It is as random as the original, and most of a
//! key has no part in any tag (see `paddy_core`), so messages would still
//! authenticate, and decrypt wrongly where the mistake is.
//!
//! A message block states it only on request: the tag already catches any
//! miscopy. A checksum only tells damage in transit from a wrong key or
//! offset, either of which also fails authentication.

mod base64;
mod crc32;

use crate::label::{self, Armor, Edge, Label};
use anyhow::{Result, bail};
use base64::Unexpected;
use crc32::Crc32;
use std::io::{self, BufRead, Write};

/// Data whose length is a multiple of this armors without `=` padding.
/// Encryption sizes messages accordingly.
pub const GROUP_BYTES: usize = base64::GROUP_BYTES;

const LINE_BYTES: usize = 48;

const _: () = assert!(LINE_BYTES.is_multiple_of(GROUP_BYTES));

const CHECKSUM_OPEN: &str = "--- CHECKSUM ";
const CHECKSUM_CLOSE: &str = " ---";

/// A line that starts with this is meant as a checksum line: it is an error
/// if it then isn't one (see [`stated_checksum`]).
const CHECKSUM_MARK: &str = "--- CHECKSUM";

fn checksum_line(checksum: u32) -> String {
    format!("{CHECKSUM_OPEN}{checksum:08X}{CHECKSUM_CLOSE}")
}

/// Parses a checksum line as [`checksum_line`] writes it: exactly eight
/// hexadecimal digits, in either case.
fn stated_checksum(line: &str) -> Option<u32> {
    let digits = line
        .strip_prefix(CHECKSUM_OPEN)?
        .strip_suffix(CHECKSUM_CLOSE)?;
    let hexadecimal = digits.len() == 8 && digits.bytes().all(|b| b.is_ascii_hexdigit());
    u32::from_str_radix(digits, 16).ok().filter(|_| hexadecimal)
}

/// Encodes `data` as a complete armored block, with a checksum line if
/// `checksum`.
#[cfg(test)]
pub fn encode(kind: Armor, data: &[u8], checksum: bool) -> String {
    let block = Vec::with_capacity(data.len() * 4 / 3 + data.len() / LINE_BYTES + 128);
    let block = (|| -> io::Result<Vec<u8>> {
        let mut writer = ArmorWriter::new(block, kind, checksum);
        writer.write_all(data)?;
        writer.finish()
    })()
    .expect("writing to memory doesn't fail");
    String::from_utf8(block).expect("armor is ASCII")
}

/// Streaming armor encoder. Writes the BEGIN line with the first of the
/// data, and the last partial line, the checksum line (if any) and the END
/// line on [`ArmorWriter::finish`]. Nothing is written before either.
pub struct ArmorWriter<W: Write> {
    inner: W,
    label: Label,
    /// Whether the BEGIN line has been written.
    begun: bool,
    pending: Vec<u8>,
    /// Of the data so far. `None` if the block is to have no checksum line.
    checksum: Option<Crc32>,
}

impl<W: Write> ArmorWriter<W> {
    pub fn new(inner: W, kind: Armor, checksum: bool) -> Self {
        ArmorWriter {
            inner,
            label: kind.label(),
            begun: false,
            pending: Vec::with_capacity(LINE_BYTES),
            checksum: checksum.then(Crc32::default),
        }
    }

    fn begin(&mut self) -> io::Result<()> {
        if !self.begun {
            writeln!(self.inner, "{}", self.label.begin())?;
            self.begun = true;
        }
        Ok(())
    }

    pub fn finish(mut self) -> io::Result<W> {
        self.begin()?;
        if !self.pending.is_empty() {
            write_line(&mut self.inner, &self.pending)?;
        }
        if let Some(checksum) = self.checksum {
            writeln!(self.inner, "{}", checksum_line(checksum.value()))?;
        }
        writeln!(self.inner, "{}", self.label.end())?;
        self.inner.flush()?;
        Ok(self.inner)
    }
}

fn write_line(out: &mut impl Write, chunk: &[u8]) -> io::Result<()> {
    out.write_all(base64::encode(chunk).as_bytes())?;
    out.write_all(b"\n")
}

impl<W: Write> Write for ArmorWriter<W> {
    fn write(&mut self, mut buf: &[u8]) -> io::Result<usize> {
        let total = buf.len();
        self.begin()?;
        // All of `buf` is consumed: written out, or kept in `pending`.
        if let Some(checksum) = &mut self.checksum {
            checksum.update(buf);
        }
        if !self.pending.is_empty() {
            let take = (LINE_BYTES - self.pending.len()).min(buf.len());
            self.pending.extend_from_slice(&buf[..take]);
            buf = &buf[take..];
            if self.pending.len() < LINE_BYTES {
                return Ok(total);
            }
            write_line(&mut self.inner, &self.pending)?;
            self.pending.clear();
        }
        let (lines, rest) = buf.as_chunks::<LINE_BYTES>();
        for line in lines {
            write_line(&mut self.inner, line)?;
        }
        self.pending.extend_from_slice(rest);
        Ok(total)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Decodes the rest of a `kind` block into `out`. `reader` is positioned just
/// past the BEGIN line, which was line `line_no` of the input (see
/// [`crate::label::find_begin`]).
///
/// Returns whether the block has a checksum line, which is optional. Errors
/// if the block is malformed, or has a checksum line that its data doesn't
/// match. Data may have been written to `out` by then: it is for the caller
/// to discard.
pub fn decode_body(
    kind: Armor,
    mut reader: impl BufRead,
    mut line_no: usize,
    out: &mut impl Write,
) -> Result<bool> {
    let label = kind.label();
    let end = label.end();
    let mut line = Vec::new();
    // Decoded but not yet written to `out`.
    let mut bytes: Vec<u8> = Vec::with_capacity(8192 + 64);
    let mut decoder = base64::Decoder::default();
    let mut checksum = Crc32::default();
    let mut stated = None;
    loop {
        if !label::read_line(&mut reader, &mut line)? {
            bail!("missing `{end}` line");
        }
        line_no += 1;
        let text = String::from_utf8_lossy(&line);
        let trimmed = text.trim();
        if trimmed == end {
            break;
        }
        if trimmed.starts_with(CHECKSUM_MARK) {
            if stated.is_some() {
                bail!("line {line_no}: a second checksum line in the {label} block");
            }
            let Some(value) = stated_checksum(trimmed) else {
                bail!(
                    "line {line_no}: {trimmed:?} is not a checksum line: expected `{}`, with \
                     eight hexadecimal digits for the zeros",
                    checksum_line(0)
                );
            };
            stated = Some(value);
            continue;
        }
        let begins_another = matches!(Label::of_line(trimmed), Some((Edge::Begin, _)));
        if trimmed.starts_with("--- ") || begins_another {
            bail!("line {line_no}: unexpected {trimmed:?} inside {label} block");
        }
        // The checksum is of all of the data, so none may follow its line.
        if stated.is_some() && !trimmed.is_empty() {
            bail!("line {line_no}: the {label} block has data after its checksum line");
        }
        // Columns count characters of the untrimmed line.
        for (col, c) in text.chars().enumerate() {
            if c.is_whitespace() {
                continue;
            }
            if let Err(unexpected) = decoder.push(c, &mut bytes) {
                let problem = match unexpected {
                    Unexpected::Character => format!("{c:?} is not a base64 character"),
                    Unexpected::Padding => "unexpected `=`: there is nothing here to pad".into(),
                    Unexpected::AfterPadding => "there is data after the `=` padding".into(),
                };
                bail!("line {line_no}, column {}: {problem}", col + 1);
            }
        }
        if bytes.len() >= 8192 {
            write_decoded(&mut bytes, &mut checksum, out)?;
        }
    }

    if !decoder.is_complete() {
        bail!("the {label} block is truncated or corrupted (it ends partway through a byte)");
    }
    write_decoded(&mut bytes, &mut checksum, out)?;

    // Neither checksum is put in the error: each reveals something of a key.
    if stated.is_some_and(|stated| stated != checksum.value()) {
        bail!(
            "the {label} block doesn't match its checksum line: the data or the line was \
             changed on the way (a miscopied character, a missing line). Copy the block again"
        );
    }
    Ok(stated.is_some())
}

/// Adds `bytes` to `checksum`, writes them to `out`, and clears them.
fn write_decoded(
    bytes: &mut Vec<u8>,
    checksum: &mut Crc32,
    out: &mut impl Write,
) -> io::Result<()> {
    checksum.update(bytes);
    out.write_all(bytes)?;
    bytes.clear();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::sample;

    /// Decodes the first block in `input`, which must be a base64 block.
    /// Returns its kind, its data and whether it has a checksum line.
    fn decode_all(input: &[u8]) -> Result<(Armor, Vec<u8>, bool)> {
        let mut rest = input;
        let (found, line_no) = label::find_begin(&mut rest)?;
        let Label::Armor(kind) = found else {
            panic!("not a base64 block: {found}");
        };
        let mut out = Vec::new();
        let checksum = decode_body(kind, rest, line_no, &mut out)?;
        Ok((kind, out, checksum))
    }

    fn decode(input: &[u8]) -> Result<(Armor, Vec<u8>)> {
        decode_all(input).map(|(kind, data, _)| (kind, data))
    }

    fn encode(kind: Armor, data: &[u8]) -> String {
        super::encode(kind, data, false)
    }

    fn encode_checked(kind: Armor, data: &[u8]) -> String {
        super::encode(kind, data, true)
    }

    const MESSAGE: Armor = Armor::Message;

    #[test]
    fn blocks_are_lines_of_forty_eight_bytes_between_their_labels() {
        assert_eq!(
            encode(Armor::Key, b"foobar"),
            "--- BEGIN PADDY KEY ---\nZm9vYmFy\n--- END PADDY KEY ---\n"
        );
        assert_eq!(
            encode(MESSAGE, &[]),
            "--- BEGIN PADDY MESSAGE ---\n--- END PADDY MESSAGE ---\n"
        );
        assert_eq!(
            encode_checked(Armor::Key, b"foobar"),
            "--- BEGIN PADDY KEY ---\nZm9vYmFy\n--- CHECKSUM 9EF61F95 ---\n--- END PADDY KEY ---\n"
        );
        assert_eq!(
            encode_checked(MESSAGE, b"foobar"),
            "--- BEGIN PADDY MESSAGE ---\nZm9vYmFy\n--- CHECKSUM 9EF61F95 ---\n--- END PADDY MESSAGE ---\n"
        );
        assert_eq!(
            encode_checked(MESSAGE, &[]),
            "--- BEGIN PADDY MESSAGE ---\n--- CHECKSUM 00000000 ---\n--- END PADDY MESSAGE ---\n"
        );
        // The 49th byte starts a second line.
        let text = encode(MESSAGE, &[0xFF; 49]);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines,
            [
                "--- BEGIN PADDY MESSAGE ---",
                &"/".repeat(64),
                "/w==",
                "--- END PADDY MESSAGE ---",
            ]
        );
        assert!(text.ends_with("---\n"));
    }

    #[test]
    fn round_trips_all_lengths() {
        for n in (0..=145).chain([1234, 5000]) {
            let data = sample(n);
            for armor in Armor::ALL {
                for checksum in [false, true] {
                    let text = super::encode(armor, &data, checksum);
                    for line in text.lines() {
                        assert!(line.len() <= 64 || line.starts_with("---"));
                    }
                    assert_eq!(text.contains(CHECKSUM_MARK), checksum, "{text}");
                    let (kind, decoded, stated) = decode_all(text.as_bytes()).unwrap();
                    assert_eq!((kind, stated), (armor, checksum), "length {n}");
                    assert_eq!(decoded, data, "length {n}");
                }
            }
        }
    }

    #[test]
    fn the_writer_gives_the_same_block_however_it_is_fed() {
        let data = sample(10_007);
        for step in [1, 3, 47, 48, 49, 4096] {
            for checksum in [false, true] {
                let mut writer = ArmorWriter::new(Vec::new(), Armor::Key, checksum);
                for chunk in data.chunks(step) {
                    writer.write_all(chunk).unwrap();
                }
                let out = writer.finish().unwrap();
                assert_eq!(
                    String::from_utf8(out).unwrap(),
                    super::encode(Armor::Key, &data, checksum),
                    "step {step}"
                );
            }
        }
    }

    #[test]
    fn ignores_surrounding_text_and_whitespace() {
        let data = sample(100);
        let body = encode(MESSAGE, &data).replace('\n', "\r\n  ");
        let text = format!("Hi Bob,\n\nhere you go:\n\n{body}\n-- \nAlice\n");
        let (kind, decoded) = decode(text.as_bytes()).unwrap();
        assert_eq!(kind, MESSAGE);
        assert_eq!(decoded, data);

        // Other line endings (`\r\n`, lone `\r`) and a leading byte order
        // mark.
        let block = encode(MESSAGE, &data);
        for text in [
            block.replace('\n', "\r\n"),
            block.replace('\n', "\r"),
            format!("\u{FEFF}{block}"),
            format!("\u{FEFF}{}", block.replace('\n', "\r")),
        ] {
            let (kind, decoded) = decode(text.as_bytes()).unwrap();
            assert_eq!((kind, decoded), (MESSAGE, data.clone()), "{text:?}");
        }
    }

    #[test]
    fn reads_other_kinds_of_base64() {
        for n in [1000, 1001, 1002] {
            let data = sample(n);
            let text = encode(MESSAGE, &data);
            let (begin, end) = (MESSAGE.label().begin(), MESSAGE.label().end());
            let lines: Vec<&str> = text.lines().filter(|l| !l.starts_with("--- ")).collect();
            let body = lines.join("\n");
            let url = body.replace('+', "-").replace('/', "_");
            assert!(url.contains('-') && url.contains('_') && !url.contains('+'));
            for body in [
                body.trim_end_matches('=').to_string(),
                url.replace('\n', ""),
                url.replacen('-', "+", 3),
                // Arbitrary whitespace and line lengths.
                body.chars().map(|c| format!("{c} ")).collect(),
                body.chars().map(|c| format!("{c}\n\n")).collect(),
                // Padding on a line of its own.
                body.replace('=', "\n="),
            ] {
                let text = format!("{begin}\n{body}\n{end}\n");
                assert_eq!(decode(text.as_bytes()).unwrap().1, data, "{text}");
            }
            // Leading hyphens are data unless a space follows.
            let hyphens = format!("{begin}\n---\n-\n{end}\n");
            assert_eq!(decode(hyphens.as_bytes()).unwrap().1, [0xFB, 0xEF, 0xBE]);
        }
    }

    #[test]
    fn rejects_malformed_armor() {
        assert!(decode(b"no armor here").is_err());
        let text = encode(MESSAGE, &sample(52));
        let last = text.lines().nth(2).unwrap();
        assert!(last.ends_with("==") && last.len() == 8, "{last}");
        let missing_end = text.replace(&MESSAGE.label().end(), "");
        assert!(decode(missing_end.as_bytes()).is_err());

        let error = |line: &str| {
            let text = text.replacen(last, line, 1);
            decode(text.as_bytes()).unwrap_err().to_string()
        };
        for bad in ["*", "~", "$", ".", "\u{ff10}", "\u{2013}"] {
            let err = error(&last.replacen(&last[..1], bad, 1));
            assert!(
                err.starts_with("line 3, column 1: ")
                    && err.ends_with(" is not a base64 character"),
                "{err}"
            );
        }
        // Padding must be complete or absent.
        for (line, problem) in [
            (last[..7].to_string(), "truncated or corrupted"),
            (format!("{last}="), "line 3, column 9: unexpected `=`"),
            (format!("={last}"), "line 3, column 1: unexpected `=`"),
            (format!("{last}AAAA"), "line 3, column 9: there is data"),
            (format!("{last}\nAAAA"), "line 4, column 1: there is data"),
        ] {
            let err = error(&line);
            assert!(err.contains(problem), "{line}: {err}");
        }
        // Columns count characters, not bytes, of the untrimmed line.
        for (line, column) in [
            (format!(" \t{}*", &last[..2]), 5),
            (format!("\u{2003}\u{2003}{}\u{e9}", &last[..4]), 7),
        ] {
            let err = error(&line);
            let at = format!("line 3, column {column}: ");
            assert!(
                err.starts_with(&at) && err.ends_with(" is not a base64 character"),
                "{line:?}: {err}"
            );
        }
        // Lines that end with a lone `\r` are counted too.
        let cr_only = text
            .replacen(last, &format!("{last}=="), 1)
            .replace('\n', "\r");
        let err = decode(cr_only.as_bytes()).unwrap_err().to_string();
        assert!(err.starts_with("line 3, column 9: "), "{err}");
        // A dangling character; nonzero trailing bits.
        for line in [&last[..5], &format!("{}B", &last[..5])] {
            let err = error(line);
            assert!(err.contains("truncated or corrupted"), "{line}: {err}");
        }
        let err = error(&Armor::Key.label().begin());
        assert!(err.contains("unexpected"), "{err}");
    }

    /// The base64 lines that a block of `data` has between its labels.
    fn data_lines(data: &[u8]) -> String {
        let block = encode(Armor::Key, data);
        let lines = block.lines().filter(|line| !line.starts_with("--- "));
        lines.map(|line| format!("{line}\n")).collect()
    }

    fn block_of(kind: Armor, body: &str) -> String {
        let label = kind.label();
        format!("{}\n{body}{}\n", label.begin(), label.end())
    }

    #[test]
    fn checksum_lines_are_read_as_they_are_written() {
        assert_eq!(checksum_line(0x9EF6_1F95), "--- CHECKSUM 9EF61F95 ---");
        assert_eq!(checksum_line(0xAB), "--- CHECKSUM 000000AB ---");
        for checksum in [0, 1, 0x9EF6_1F95, u32::MAX] {
            let line = checksum_line(checksum);
            assert!(line.starts_with(CHECKSUM_MARK), "{line}");
            assert_eq!(stated_checksum(&line), Some(checksum));
            assert_eq!(stated_checksum(&line.to_lowercase()), None, "{line}");
        }
        // Only the digits may be in lowercase.
        assert_eq!(
            stated_checksum("--- CHECKSUM 9ef61f95 ---"),
            Some(0x9EF6_1F95)
        );
        for line in [
            "--- CHECKSUM ---",
            "--- CHECKSUM  ---",
            "--- CHECKSUM 9EF61F9 ---",
            "--- CHECKSUM 9EF61F951 ---",
            "--- CHECKSUM 9EF61F9G ---",
            "--- CHECKSUM +EF61F95 ---",
            "--- CHECKSUM 9EF6 1F95 ---",
            "--- CHECKSUM 9EF61F95",
            "--- CHECKSUM 9EF61F95 --- ",
            "CHECKSUM 9EF61F95",
            "9EF61F95",
        ] {
            assert_eq!(stated_checksum(line), None, "{line:?}");
        }
        // Not a label, even to the fuzzy paper match.
        assert_eq!(Label::of_line(&checksum_line(0x9EF6_1F95)), None);
    }

    #[test]
    fn a_block_that_was_miscopied_fails_its_checksum() {
        let data = sample(1000);
        let refusal = |text: &str| decode(text.as_bytes()).unwrap_err().to_string();
        for kind in Armor::ALL {
            let block = encode_checked(kind, &data);
            assert_eq!(
                decode_all(block.as_bytes()).unwrap(),
                (kind, data.clone(), true)
            );
            let lines: Vec<&str> = block.lines().collect();
            // BEGIN, 21 lines of data, the checksum, END.
            assert_eq!(lines.len(), 1 + 21 + 2);
            assert!(lines[22].starts_with(CHECKSUM_MARK), "{block}");
            let no_match = format!("the {} block doesn't match its checksum line", kind.label());

            // One wrong character, anywhere in the data.
            for line in 1..=21 {
                for column in [0, 13, lines[line].len() - 1] {
                    let was = lines[line].as_bytes()[column];
                    if was == b'=' {
                        continue;
                    }
                    for other in *b"AB9" {
                        if was == other {
                            continue;
                        }
                        let mut changed = lines.clone();
                        let mut text = changed[line].as_bytes().to_vec();
                        text[column] = other;
                        let text = String::from_utf8(text).unwrap();
                        changed[line] = &text;
                        let err = refusal(&changed.join("\n"));
                        // The result may not be valid base64 at all.
                        assert!(
                            err.contains(&no_match) || err.contains("truncated or corrupted"),
                            "line {line}, column {column}: {err}"
                        );
                    }
                }
            }
            for line in [1, 10, 21] {
                let mut lost = lines.clone();
                lost.remove(line);
                assert!(refusal(&lost.join("\n")).contains(&no_match), "{line}");
                let mut twice = lines.clone();
                twice.insert(line, lines[line]);
                let err = refusal(&twice.join("\n"));
                // A second copy of the last line follows its padding.
                assert!(
                    err.contains(&no_match) || err.contains("after the `=` padding"),
                    "{line}: {err}"
                );
            }
            let mut swapped = lines.clone();
            swapped.swap(3, 4);
            assert!(refusal(&swapped.join("\n")).contains(&no_match));
            // One dropped character shifts all that follows it: what is left
            // isn't whole groups any more.
            let dropped = block.replacen(&lines[5][..10], &lines[5][..9], 1);
            assert_ne!(dropped, block);
            assert!(decode(dropped.as_bytes()).is_err());
            // A dropped group leaves valid base64.
            let dropped = block.replacen(&lines[5][..12], &lines[5][..8], 1);
            assert!(refusal(&dropped).contains(&no_match));
            // A wrong digit in the checksum line.
            let digits = &lines[22][CHECKSUM_OPEN.len()..][..8];
            let other = if &digits[..1] == "0" { "1" } else { "0" };
            let wrong = lines[22].replacen(&digits[..1], other, 1);
            assert!(refusal(&block.replace(lines[22], &wrong)).contains(&no_match));
            let another = encode_checked(kind, &sample(999));
            let its_checksum = another.lines().rev().nth(1).unwrap();
            assert!(refusal(&block.replace(lines[22], its_checksum)).contains(&no_match));

            // The error doesn't reveal the stated checksum.
            let err = refusal(&swapped.join("\n"));
            assert!(!err.contains(digits), "{err}");

            // The same data, encoded another way, still matches.
            for text in [
                block.replace('\n', "\r\n"),
                block.replace('\n', "\n\n  "),
                block.replace('+', "-").replace('/', "_"),
                block.replace('=', ""),
                block.replace(digits, &digits.to_lowercase()),
                block.replace(lines[22], &format!("\n  {} \t\n", lines[22])),
            ] {
                assert_eq!(decode(text.as_bytes()).unwrap().1, data, "{text}");
            }
            // Without the checksum line, the damaged block decodes.
            let unchecked = swapped.join("\n").replace(&format!("{}\n", lines[22]), "");
            let (_, read, stated) = decode_all(unchecked.as_bytes()).unwrap();
            assert!(!stated && read != data && read.len() == data.len());
        }
    }

    #[test]
    fn a_block_has_one_checksum_line_at_most_after_its_data() {
        let data = sample(100);
        let lines = data_lines(&data);
        for kind in Armor::ALL {
            let checked = encode_checked(kind, &data);
            let checksum = checked.lines().rev().nth(1).unwrap().to_string();
            assert_eq!(
                stated_checksum(&checksum).map(checksum_line),
                Some(checksum.clone())
            );
            assert_eq!(checked, block_of(kind, &format!("{lines}{checksum}\n")));
            let read = |body: &str| decode_all(block_of(kind, body).as_bytes());
            let refusal = |body: &str| read(body).unwrap_err().to_string();

            assert_eq!(read(&lines).unwrap(), (kind, data.clone(), false));
            assert_eq!(read("").unwrap(), (kind, Vec::new(), false));
            // The checksum of no data is 0.
            let empty = "--- CHECKSUM 00000000 ---\n";
            assert_eq!(read(empty).unwrap(), (kind, Vec::new(), true));
            assert!(refusal("--- CHECKSUM 00000001 ---\n").contains("doesn't match"));

            for line in [
                "--- CHECKSUM ---",
                "--- CHECKSUM 9EF61F9 ---",
                "--- CHECKSUM 9EF61F9G ---",
                "--- CHECKSUM: 9EF61F95 ---",
                "--- CHECKSUM 9EF61F95",
            ] {
                let err = refusal(&format!("{lines}{line}\n"));
                assert!(
                    err.starts_with("line 5: ") && err.contains("is not a checksum line"),
                    "{line}: {err}"
                );
            }
            let err = refusal(&format!("{lines}{checksum}\n{checksum}\n"));
            assert!(err.starts_with("line 6: a second checksum line"), "{err}");
            let err = refusal(&format!("{checksum}\n{lines}"));
            let goes_on = format!(
                "line 3: the {} block has data after its checksum line",
                kind.label()
            );
            assert!(err.starts_with(&goes_on), "{err}");
            let err = refusal(&format!("{lines}{checksum}\nAAAA\n"));
            assert!(err.starts_with("line 6: "), "{err}");
            // Blank lines are no data, even after the checksum line.
            let spaced = format!("{lines}\n{checksum}\n\n \n");
            assert_eq!(read(&spaced).unwrap(), (kind, data.clone(), true));
            // Truncation is reported in preference to a checksum mismatch.
            let cut = lines.trim_end().trim_end_matches('=');
            let err = refusal(&format!("{}\n{checksum}\n", &cut[..cut.len() - 1]));
            assert!(err.contains("truncated or corrupted"), "{err}");
        }
    }

    #[test]
    fn whole_groups_need_no_padding() {
        for n in 0..=150 {
            let text = encode(MESSAGE, &sample(n));
            assert_eq!(text.contains('='), !n.is_multiple_of(GROUP_BYTES), "{n}");
        }
    }

    /// A paper block's body is all valid base64 characters, so only its
    /// label can reject it.
    #[test]
    fn rejects_paper_blocks() {
        let paper = Label::Paper;
        let lines = "003G-W5GX-4GP3-6EJ2-AJ7W-ARYV\n9585-GQV6-DSTQ-S14B-K6Y1-3YZZ\n";
        let text = format!("{}\n{lines}{}\n", paper.begin(), paper.end());
        // Including a fuzzily matched label.
        let begin = paper.begin();
        for begin in [&begin, &begin.to_lowercase().replace('-', "")] {
            let text = text.replace(&paper.begin(), begin);
            let key = encode(Armor::Key, &sample(100));
            let first = format!("{text}\n{key}");
            let found = label::find_begin(&mut first.as_bytes()).unwrap();
            assert_eq!(found, (paper, 1), "{first}");
            // Inside a base64 block, its BEGIN line is an error.
            let key_end = Armor::Key.label().end();
            let unfinished = key.replace(&key_end, "");
            let inside = format!("{unfinished}{text}{key_end}\n");
            let err = decode(inside.as_bytes()).unwrap_err().to_string();
            assert!(err.contains("line 6: unexpected"), "{err}");
        }
    }
}
