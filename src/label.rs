//! Block labels: the BEGIN and END lines that delimit a message or key in
//! text form and name its type.
//!
//! ```text
//! --- BEGIN PADDY MESSAGE ---
//! ...
//! --- END PADDY MESSAGE ---
//! ```
//!
//! The body is base64 (`armor`) or hand-copyable lines (`paper`); this module
//! holds what the two share.
//!
//! A message block's label doesn't say which format the message has: the
//! first byte of the block's contents does (see `commands::encrypt`).

use anyhow::{Result, bail};
use std::fmt;
use std::io::{self, BufRead, ErrorKind, Read};

/// The content type of a base64 block (see `armor`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Armor {
    Message,
    Key,
}

impl Armor {
    pub const ALL: [Armor; 2] = [Armor::Message, Armor::Key];

    pub fn label(self) -> Label {
        Label::Armor(self)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Label {
    /// Base64 (see `armor`).
    Armor(Armor),
    /// Hand-copied message (see `paper`).
    Paper,
}

/// Which delimiter line a label is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Edge {
    Begin,
    End,
}

const BEGIN: &str = "--- BEGIN ";
const END: &str = "--- END ";

const CLOSE: &str = " ---";

/// Some editors start a text file with this. It isn't whitespace to
/// `char::is_whitespace`.
const BYTE_ORDER_MARK: char = '\u{FEFF}';

impl Label {
    fn text(self) -> &'static str {
        match self {
            Label::Armor(Armor::Message) => "PADDY MESSAGE",
            Label::Armor(Armor::Key) => "PADDY KEY",
            Label::Paper => "PAPER PADDY MESSAGE",
        }
    }

    pub fn begin(self) -> String {
        format!("{BEGIN}{}{CLOSE}", self.text())
    }

    pub fn end(self) -> String {
        format!("{END}{}{CLOSE}", self.text())
    }

    /// Parses `line` as a label line.
    ///
    /// A base64 label must match exactly, apart from surrounding whitespace
    /// and a byte order mark. A paper label may have been copied by hand, so
    /// it is matched on its letters and digits alone, case-insensitively,
    /// within [`MAX_WRONG_LETTERS`] edits.
    pub fn of_line(line: &str) -> Option<(Edge, Label)> {
        let trimmed = line.trim_matches(|c: char| c.is_whitespace() || c == BYTE_ORDER_MARK);
        let armor = [(Edge::Begin, BEGIN), (Edge::End, END)]
            .into_iter()
            .find_map(|(edge, open)| {
                let text = trimmed.strip_prefix(open)?.strip_suffix(CLOSE)?;
                let mut labels = Armor::ALL.into_iter().map(Label::Armor);
                Some((edge, labels.find(|label| label.text() == text)?))
            });
        armor.or_else(|| Some((match_paper(line)?, Label::Paper)))
    }
}

impl fmt::Display for Label {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.text())
    }
}

/// Reads the next line of `reader` into `line`, replacing what was there,
/// without its ending. Returns false at the end of the input.
///
/// A line ends with `\n`, `\r\n` or `\r` alone. Everything that reads a
/// block reads its lines with this, so that all of it counts lines alike.
pub fn read_line(reader: &mut impl BufRead, line: &mut Vec<u8>) -> io::Result<bool> {
    line.clear();
    let mut any = false;
    // Whether the line has ended with `\r`, which a `\n` may still follow.
    let mut ended = false;
    loop {
        let available = match reader.fill_buf() {
            Ok(available) => available,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if ended {
            // `\r\n` is one ending.
            if available.first() == Some(&b'\n') {
                reader.consume(1);
            }
            return Ok(true);
        }
        if available.is_empty() {
            return Ok(any);
        }
        any = true;
        let (used, ending) = match available.iter().position(|&b| b == b'\n' || b == b'\r') {
            Some(at) => {
                line.extend_from_slice(&available[..at]);
                (at + 1, Some(available[at]))
            }
            None => {
                line.extend_from_slice(available);
                (available.len(), None)
            }
        };
        reader.consume(used);
        match ending {
            Some(b'\n') => return Ok(true),
            Some(_) => ended = true,
            None => {}
        }
    }
}

/// Consumes `reader` through the first BEGIN line, ignoring what precedes
/// it. Returns the label and its 1-based line number.
pub fn find_begin(reader: &mut impl BufRead) -> Result<(Label, usize)> {
    let mut line = Vec::new();
    let mut line_no = 0;
    loop {
        if !read_line(reader, &mut line)? {
            bail!("no `--- BEGIN PADDY ... ---` line found in input");
        }
        line_no += 1;
        if let Some((Edge::Begin, label)) = Label::of_line(&String::from_utf8_lossy(&line)) {
            return Ok((label, line_no));
        }
    }
}

/// How many bytes at the start of an input [`find_block`] searches for a
/// BEGIN line. A block that was meant to be read is at the top of its file,
/// or after a few lines that came with it, and input that isn't one may be
/// gigabytes long.
pub const BLOCK_SEARCH_LEN: usize = 1 << 16;

/// Finds the first block of text in `input`. Returns its label, the 1-based
/// number of its BEGIN line, and what follows that line; what precedes the
/// line is ignored. Returns `None` if no BEGIN line lies wholly within the
/// first [`BLOCK_SEARCH_LEN`] bytes: such input is a message or a key as it
/// is.
///
/// A block isn't found by chance in binary input. Ciphertext is as random as
/// the pad, and a key is the pad, so a line of either reads as a label (even
/// as a paper label, which is matched loosely) about as often as it is any
/// other given text of that length.
///
/// `input` needn't be all of what is read: its first [`BLOCK_SEARCH_LEN`]
/// bytes and one more give the same answer. The extra byte tells a BEGIN
/// line that ends where the search does from one that goes on.
pub fn find_block(input: &[u8]) -> Option<(Label, usize, &[u8])> {
    let mut head = Read::take(input, BLOCK_SEARCH_LEN as u64);
    let (label, line_no) = find_begin(&mut head).ok()?;
    let mut rest = head.into_inner();
    // If the search stopped at its limit with input left over, the BEGIN
    // line may have been cut off there rather than ended.
    let searched = input.len() - rest.len();
    if searched == BLOCK_SEARCH_LEN && !rest.is_empty() {
        match input[searched - 1] {
            b'\n' => {}
            // `\r\n` is one ending, the rest of which is still to come.
            b'\r' => rest = rest.strip_prefix(b"\n").unwrap_or(rest),
            // The line goes on, with what may be no part of a label.
            _ => return None,
        }
    }
    Some((label, line_no, rest))
}

/// Edit distance tolerated in a paper label.
const MAX_WRONG_LETTERS: usize = 3;

/// Fuzzy-matches `line` against the paper labels.
fn match_paper(line: &str) -> Option<Edge> {
    // Longer lines can't match. Bounds the work, as this runs on every line of
    // a block.
    const LONGEST: usize = "BEGINPAPERPADDYMESSAGE".len() + MAX_WRONG_LETTERS;
    let letters: Vec<char> = line
        .chars()
        .filter(|c| c.is_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .take(LONGEST + 1)
        .collect();
    if letters.len() > LONGEST {
        return None;
    }
    // BEGIN comes first so that it wins ties in `min_by_key`. The two labels
    // are four edits apart, so a line can be two from each (`EGN` for
    // `BEGIN`). A block is only found by its BEGIN line, so a tie read as
    // END would lose the block, whereas an END line read as BEGIN ends its
    // block all the same (see `paper::Paper::read`).
    let labels = [
        (Edge::Begin, Label::Paper.begin()),
        (Edge::End, Label::Paper.end()),
    ];
    let wrong = labels.into_iter().filter_map(|(edge, label)| {
        let label: Vec<char> = label.chars().filter(|c| c.is_alphanumeric()).collect();
        let near = letters.len().abs_diff(label.len()) <= MAX_WRONG_LETTERS;
        near.then(|| (wrong_letters(&letters, &label), edge))
    });
    let (wrong, edge) = wrong.min_by_key(|&(wrong, _)| wrong)?;
    (wrong <= MAX_WRONG_LETTERS).then_some(edge)
}

/// Levenshtein distance.
fn wrong_letters(a: &[char], b: &[char]) -> usize {
    // row[j]: distance from the consumed prefix of `a` to `b[..j]`.
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, x) in a.iter().enumerate() {
        let mut diagonal = row[0];
        row[0] = i + 1;
        for (j, y) in b.iter().enumerate() {
            let replaced = diagonal + usize::from(x != y);
            diagonal = row[j + 1];
            row[j + 1] = replaced.min(diagonal + 1).min(row[j] + 1);
        }
    }
    row[b.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_are_what_blocks_begin_and_end_with() {
        assert_eq!(Armor::Key.label(), Label::Armor(Armor::Key));
        assert_eq!(Armor::Key.label().begin(), "--- BEGIN PADDY KEY ---");
        assert_eq!(Armor::Key.label().end(), "--- END PADDY KEY ---");
        assert_eq!(Armor::Key.label().to_string(), "PADDY KEY");
        let message = Armor::Message.label();
        assert_eq!(message.begin(), "--- BEGIN PADDY MESSAGE ---");
        assert_eq!(message.end(), "--- END PADDY MESSAGE ---");
        assert_eq!(Label::Paper.begin(), "--- BEGIN PAPER PADDY MESSAGE ---");
        assert_eq!(Label::Paper.end(), "--- END PAPER PADDY MESSAGE ---");
        let all = Armor::ALL
            .map(Label::Armor)
            .into_iter()
            .chain([Label::Paper]);
        for label in all {
            assert_eq!(Label::of_line(&label.begin()), Some((Edge::Begin, label)));
            assert_eq!(Label::of_line(&label.end()), Some((Edge::End, label)));
            assert_eq!(label.to_string(), label.text());
        }
    }

    fn begins(line: &str) -> Option<Label> {
        match Label::of_line(line)? {
            (Edge::Begin, label) => Some(label),
            (Edge::End, _) => None,
        }
    }

    fn ends_paper(line: &str) -> bool {
        matches!(Label::of_line(line), Some((Edge::End, Label::Paper)))
    }

    #[test]
    fn paper_labels_can_be_copied_carelessly() {
        let paper = Some(Label::Paper);
        let armor = |armor| Some(Label::Armor(armor));
        for (line, label) in [
            ("--- BEGIN PAPER PADDY MESSAGE ---", paper),
            ("begin paper paddy message", paper),
            ("  -BEGIN- paper.paddy: MESSAGE!\r\n", paper),
            ("— BEGIN PAPERPADDYMESSAGE —", paper),
            // Up to three edits.
            ("BEG1N PAPER PADDY MESSAGE", paper),
            ("BEGN PAPER PADY MESAGE", paper),
            ("BEGIN PAPPER PADDDY MESSSAGE", paper),
            ("BEGIN PAPER BUDDY MASSAGE", paper),
            ("BEGIN PAPER BUDDY MASSEGE", None),
            // Base64 labels must be exact, apart from surrounding whitespace.
            ("--- BEGIN PADDY MESSAGE ---", armor(Armor::Message)),
            ("  --- BEGIN PADDY KEY ---\r\n", armor(Armor::Key)),
            ("--- begin paddy key ---", None),
            ("--- BEGIN PADDY  KEY ---", None),
            ("BEGIN PADDY KEY", None),
            ("--- END PAPER PADDY MESSAGE ---", None),
            ("--- END PADDY KEY ---", None),
            ("--- BEGIN PAPER PADDY KEY ---", None),
            ("--- BEGIN PAPER ---", None),
            ("--- BEGIN ---", None),
            ("", None),
            ("003G-W5GX-4GP3-6EJ2-592D-G8SC", None),
        ] {
            assert_eq!(begins(line), label, "{line}");
        }
        // Armor labels never fuzzy-match as paper ones.
        for armor in Armor::ALL {
            assert_eq!(match_paper(&armor.label().begin()), None);
            assert_eq!(match_paper(&armor.label().end()), None);
            assert!(!ends_paper(&armor.label().end()));
        }
        let end = Label::Paper.end();
        assert!(ends_paper(&end));
        assert!(ends_paper(&end.to_lowercase().replace('-', "")));
        assert!(!ends_paper(&Label::Paper.begin()));
        assert!(ends_paper("END PAPER PADY MESAGE"));
        assert!(!ends_paper("end"));
        let key_end = Some((Edge::End, Label::Armor(Armor::Key)));
        assert_eq!(Label::of_line("  --- END PADDY KEY ---\r\n"), key_end);
        assert_eq!(Label::of_line("--- end paddy key ---"), None);
        assert_eq!(Label::of_line("END PADDY KEY"), None);
        // Very long lines are rejected cheaply.
        assert_eq!(Label::of_line(&"BEGIN PAPER ".repeat(100_000)), None);

        assert_eq!(wrong_letters(&[], &['a', 'b']), 2);
        let letters = |s: &str| s.chars().collect::<Vec<char>>();
        assert_eq!(wrong_letters(&letters("kitten"), &letters("sitting")), 3);
        assert_eq!(wrong_letters(&letters("abc"), &letters("abc")), 0);
    }

    #[test]
    fn the_first_block_is_the_one_that_is_found() {
        let find = |text: &[u8]| {
            let mut rest = text;
            let found = find_begin(&mut rest)?;
            Ok::<_, anyhow::Error>((found, String::from_utf8_lossy(rest).into_owned()))
        };
        let key = Armor::Key.label().begin();
        let key_label = Some((Edge::Begin, Label::Armor(Armor::Key)));
        let paper = "begin paper paddy mesage";

        let text = format!("Hi Bob,\r\n\r\n{key}\r\nAAAA\n{paper}\n");
        let (found, rest) = find(text.as_bytes()).unwrap();
        assert_eq!(found, (Label::Armor(Armor::Key), 3));
        assert_eq!(rest, format!("AAAA\n{paper}\n"));

        let text = format!("{paper}\n{key}\nAAAA");
        let (found, rest) = find(text.as_bytes()).unwrap();
        assert_eq!(found, (Label::Paper, 1));
        assert_eq!(rest, format!("{key}\nAAAA"));

        // No trailing newline.
        let (found, rest) = find(key.as_bytes()).unwrap();
        assert_eq!((found, rest.as_str()), ((Label::Armor(Armor::Key), 1), ""));

        // Non-UTF-8 lines are skipped like any other.
        let text = [b"\xFF\xFE\n\x80\n", key.as_bytes()].concat();
        assert_eq!(find(&text).unwrap().0, (Label::Armor(Armor::Key), 3));

        // A leading byte order mark is no part of a label.
        for label in [key.as_str(), paper] {
            let text = format!("\u{FEFF}{label}\nAAAA\n");
            let (found, rest) = find(text.as_bytes()).unwrap();
            assert_eq!((found.1, rest.as_str()), (1, "AAAA\n"), "{label}");
        }
        assert_eq!(Label::of_line(&format!(" \u{FEFF}{key}\r")), key_label);
        // One inside the label isn't ignored.
        assert_eq!(Label::of_line(&key.replace(' ', "\u{FEFF}")), None);

        for text in ["", "no block here", "--- END PADDY KEY ---\n"] {
            let err = find(text.as_bytes()).unwrap_err().to_string();
            assert!(err.contains("no `--- BEGIN PADDY"), "{text:?}: {err}");
        }
    }

    /// The tie-break in [`match_paper`].
    #[test]
    fn a_line_that_could_be_either_label_begins_a_block() {
        let letters =
            |line: &str| -> Vec<char> { line.chars().filter(|c| c.is_alphanumeric()).collect() };
        // The edit distances from `line` to the BEGIN and END labels.
        let label = Label::Paper;
        let from = |line: &str| {
            [label.begin(), label.end()]
                .map(|label| wrong_letters(&letters(line), &letters(&label)))
        };
        assert_eq!(from(&label.begin()), [0, 4]);

        for word in ["EGN", "BEN", "BEIND", "BEGD"] {
            let line = format!("{word} PAPER PADDY MESSAGE");
            assert_eq!(from(&line), [2, 2], "{line}");
            assert_eq!(begins(&line), Some(label), "{line}");
            assert!(!ends_paper(&line), "{line}");
            let text = format!("{line}\n0000\n");
            let found = find_begin(&mut text.as_bytes()).unwrap();
            assert_eq!(found, (label, 1), "{line}");
        }
        // A BEGIN line with up to three edits is still one, as long as it is
        // at least as far from the END line.
        for (was, wrong) in [("BEGIN", "BEN"), ("PAPER", "PAPR"), ("PADDY", "PADI")] {
            let line = label
                .begin()
                .replace(was, wrong)
                .replace("MESSAGE", "MESAGE");
            let [begin, end] = from(&line);
            assert!(begin <= 3 && begin <= end, "{line}");
            assert_eq!(begins(&line), Some(label), "{line}");
        }
        // A line nearer to the END line is read as that, though it is within
        // three edits of the BEGIN line.
        for word in ["EN", "BEND"] {
            let line = format!("{word} PAPER PADDY MESSAGE");
            assert_eq!(from(&line), [3, 1], "{line}");
            assert!(ends_paper(&line), "{line}");
        }
    }

    #[test]
    fn a_block_is_found_by_a_begin_line_near_the_start_of_the_input() {
        let key = Label::Armor(Armor::Key);
        let begin = key.begin();
        let found = |input: &str| {
            find_block(input.as_bytes()).map(|(label, line_no, rest)| {
                (label, line_no, String::from_utf8(rest.to_vec()).unwrap())
            })
        };
        let block = |line_no: usize, rest: &str| Some((key, line_no, rest.to_string()));

        assert_eq!(found(&format!("{begin}\nAAAA\n")), block(1, "AAAA\n"));
        let mail = format!("Hi Bob,\r\n\r\n{begin}\r\nAAAA\r\n");
        assert_eq!(found(&mail), block(3, "AAAA\r\n"));
        assert_eq!(found(&begin), block(1, ""));
        let paper = found("begin paper pady mesage\n0000");
        assert_eq!(paper, Some((Label::Paper, 1, "0000".into())));
        for none in ["", "AAAA\n", "--- END PADDY KEY ---\n", "BEGIN PADDY KEY\n"] {
            assert_eq!(found(none), None, "{none:?}");
        }
        assert_eq!(find_block(&[0xFF; 100]), None);

        let limit = BLOCK_SEARCH_LEN;
        // The BEGIN line after `before` bytes of other lines, and then
        // `after`.
        let at = |before: usize, after: &str| {
            let input = format!("{}\n{begin}{after}", "x".repeat(before - 1));
            assert_eq!(input.find(&begin), Some(before));
            let all = found(&input);
            // The first `limit + 1` bytes give the same answer as all of it.
            let head = &input.as_bytes()[..input.len().min(limit + 1)];
            assert_eq!(
                find_block(head).map(|(label, line_no, _)| (label, line_no)),
                all.as_ref().map(|(label, line_no, _)| (*label, *line_no)),
                "{before}, {after:?}"
            );
            all
        };
        let room = limit - begin.len();
        // With its ending inside the limit, however it ends.
        for ending in ["\n", "\r", "\r\n"] {
            let after = format!("{ending}AAAA\n");
            assert_eq!(at(room - ending.len(), &after), block(2, "AAAA\n"));
            assert_eq!(at(1, &after), block(2, "AAAA\n"));
        }
        // A `\r\n` that the limit cuts in two is still one ending.
        assert_eq!(at(room - 1, "\r\nAAAA\n"), block(2, "AAAA\n"));
        assert_eq!(at(room - 1, "\r\n"), block(2, ""));
        // A line that ends past the limit is no BEGIN line.
        assert_eq!(at(room, "\nAAAA\n"), None);
        assert_eq!(at(room, " and so on\nAAAA\n"), None);
        assert_eq!(at(room + 1, "\nAAAA\n"), None);
        assert_eq!(at(limit, "\nAAAA\n"), None);
        assert_eq!(at(limit + 1000, "\nAAAA\n"), None);
        // Unless nothing follows the line: the input ends with it.
        assert_eq!(at(room, ""), block(2, ""));
    }

    #[test]
    fn lines_end_in_any_of_the_usual_ways() {
        // Reads through a buffer of `capacity` bytes, so that an ending can
        // fall on either side of a refill, or across one.
        let lines = |text: &str, capacity: usize| {
            let mut reader = io::BufReader::with_capacity(capacity, text.as_bytes());
            let mut lines = Vec::new();
            let mut line = b"left over".to_vec();
            while read_line(&mut reader, &mut line).unwrap() {
                lines.push(String::from_utf8(line.clone()).unwrap());
            }
            assert_eq!(line, b"", "{text:?}");
            lines
        };
        for (text, expected) in [
            ("", vec![]),
            ("a", vec!["a"]),
            ("a\n", vec!["a"]),
            ("a\r", vec!["a"]),
            ("a\r\n", vec!["a"]),
            ("a\nb", vec!["a", "b"]),
            ("a\rb", vec!["a", "b"]),
            ("a\r\nb\r\n", vec!["a", "b"]),
            // Each ending is one line's, so blank lines are counted.
            ("\n", vec![""]),
            ("\r", vec![""]),
            ("\r\n", vec![""]),
            ("\n\r", vec!["", ""]),
            ("a\n\nb", vec!["a", "", "b"]),
            ("a\r\rb", vec!["a", "", "b"]),
            ("a\r\n\r\nb", vec!["a", "", "b"]),
            ("a\r\n\nb\rc\n", vec!["a", "", "b", "c"]),
            (
                "a long line\r\nand another",
                vec!["a long line", "and another"],
            ),
        ] {
            for capacity in [1, 2, 3, 4, 64] {
                assert_eq!(lines(text, capacity), expected, "{text:?}, {capacity}");
            }
        }

        let key = Armor::Key.label().begin();
        for ending in ["\n", "\r\n", "\r"] {
            let text = format!("Hi Bob,\n\n{key}\nAAAA\n").replace('\n', ending);
            let mut rest = text.as_bytes();
            let found = find_begin(&mut rest).unwrap();
            assert_eq!(found, (Label::Armor(Armor::Key), 3), "{ending:?}");
            assert_eq!(rest, format!("AAAA{ending}").as_bytes());
        }
    }
}
