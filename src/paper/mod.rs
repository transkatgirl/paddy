//! Paper blocks: a message as text for copying by hand, with Reed-Solomon
//! parity (see `rs`) to correct copying errors.
//!
//! ```text
//! --- BEGIN PAPER PADDY MESSAGE ---
//! 003G-W5GX-4GP3-6EJ2-AJ7W-ARYV
//! ...
//! --- END PAPER PADDY MESSAGE ---
//! ```
//!
//! A line is six groups of 4 Crockford Base32 characters with a dash between
//! them: 16 characters that hold 10 message bytes, then 8 of parity for the
//! line. That parity also covers four unwritten symbols, the line's 0-based
//! number and the line count *N* (two symbols each, high then low), so a line
//! in the wrong place, or from a message of another length, is detectable.
//!
//! The *D* data lines are followed by 2 + ⌈*D*/16⌉ parity lines of the same
//! form, *N* in all. Any *D* of the *N* determine the others, and *N*
//! determines *D*. A blank line follows every fifth line.
//!
//! A message's length is a multiple of [`LINE_BYTES`], which encryption pads
//! it to, so no line is short. The dashes are part of a line (whitespace is
//! read as one): `line` relies on the group boundaries to confine a dropped
//! or added character to its group.
//!
//! The message is opaque here: a binary message preceded by its format byte
//! (see `commands::encrypt`). The parity is computed from it as sent, which is
//! public, so it reveals nothing that the message doesn't.
//!
//! # Reading
//!
//! Nothing here sees the key. [`Paper::read`] recovers the single most likely
//! message ([`Paper::message`]) for the caller to authenticate, with no
//! alternative if it isn't authentic, or fails with the lines to check
//! ([`Unreadable`]). `line` reads a single line of text by its groups, and
//! `solve` combines the lines into the message's line count and most likely
//! contents.
//!
//! A reading's *cost* is 2 per corrected character and 1 per missing or extra
//! one. A reading at the code's full capacity may be a miscorrection, so it
//! is not relied on if there are *D* cheaper ones. Nor can it vouch for its
//! own line number: `solve` takes that from the lines around it, keeping each
//! number they allow as an alternative reading. A wrong line of zero cost is
//! found from the other lines, given two spare lines for it.
//!
//! An unreadable line is still evidence: it is usually close to the line it
//! should have been and to no other, which discriminates between the messages
//! that the readable lines allow. It is never more than that: with fewer than
//! *D* lines read there is no message, and nothing is guessed to make one.

mod crockford;
mod line;
mod rs;
mod solve;

use crate::label::{self, Edge, Label};
use crate::ui::plural;
use line::Line;
use rs::{ROW, Row};
use solve::Readings;
use std::collections::BTreeSet;
use std::fmt;

/// Message bytes per line. A message's length is a multiple of this.
pub const LINE_BYTES: usize = ROW;

/// Characters per group.
const GROUP: usize = 4;

const GROUPS: usize = 6;

/// Characters per line, excluding dashes.
const LINE_CHARS: usize = GROUP * GROUPS;

const DATA_CHARS: usize = LINE_CHARS - rs::PARITY;

/// Symbols covered by a line's parity but not written.
const UNWRITTEN: usize = rs::CARRIED - DATA_CHARS;

const _: () = assert!(DATA_CHARS * 5 == LINE_BYTES * 8 && UNWRITTEN == 4);

/// Lines between blank lines.
const LINES_TOGETHER: usize = 5;

const MAX_DATA_LINES: usize = 238;

/// Maximum message length in bytes, format byte included.
pub const MAX_LEN: usize = MAX_DATA_LINES * LINE_BYTES;

/// Maximum lines including parity: each needs its own point in GF(256).
const MAX_LINES: usize = Size::of_data(MAX_DATA_LINES).total;

const _: () = assert!(MAX_LINES == 255);

/// Maximum lines in a block; a longer one is rejected. Room for every line of
/// the longest message twice, and a bound on the work spent on arbitrary
/// input.
const MAX_BLOCK_LINES: usize = 2 * MAX_LINES;

/// Minimum cost at which a reading is reported as worth checking.
const DOUBTFUL: usize = rs::PARITY - 1;

const MAX_LISTED: usize = 40;

/// A message's line counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Size {
    /// Data lines (*D*).
    data: usize,
    /// All lines, parity included (*N*).
    total: usize,
}

impl Size {
    const fn of_data(data: usize) -> Size {
        Size {
            data,
            total: data + 2 + data.div_ceil(16),
        }
    }

    /// `None` if no message has this many lines.
    fn of_total(total: usize) -> Option<Size> {
        // Each 16 data lines and their parity line span 17 lines. With the 2
        // fixed parity lines, those spans start at totals 4, 21, 38, ...
        let parity = 2 + (total + 13) / 17;
        let size = Size::of_data(total.checked_sub(parity)?);
        ((1..=MAX_DATA_LINES).contains(&size.data) && size.total == total).then_some(size)
    }
}

fn unwritten(number: usize, total: usize) -> [u8; UNWRITTEN] {
    let [number_high, number_low] = two_symbols(number);
    let [total_high, total_low] = two_symbols(total);
    [number_high, number_low, total_high, total_low]
}

fn two_symbols(n: usize) -> [u8; 2] {
    debug_assert!(n < 1 << 10);
    [(n >> 5) as u8, (n & 31) as u8]
}

/// Encodes `message` as a complete paper block.
///
/// Panics unless its length is a nonzero multiple of [`LINE_BYTES`], at most
/// [`MAX_LEN`].
pub fn encode(message: &[u8]) -> String {
    let (rows, rest) = message.as_chunks::<LINE_BYTES>();
    assert!(
        rest.is_empty() && (1..=MAX_DATA_LINES).contains(&rows.len()),
        "a message of {} bytes doesn't fit on paper",
        message.len()
    );
    let size = Size::of_data(rows.len());
    let data: Vec<(u8, Row)> = (0..).zip(rows.iter().copied()).collect();

    let label = Label::Paper;
    let mut block = label.begin();
    block.push('\n');
    let lines = rs::interpolate(&data, 0..size.total as u8);
    for (number, row) in lines.iter().enumerate() {
        block.push_str(&encode_line(number, size, row));
        block.push('\n');
        if (number + 1).is_multiple_of(LINES_TOGETHER) {
            block.push('\n');
        }
    }
    block.push_str(&label.end());
    block.push('\n');
    block
}

fn encode_line(number: usize, size: Size, row: &Row) -> String {
    let chars = written(number, size, row).map(crockford::character);
    let groups: Vec<String> = chars.chunks(GROUP).map(String::from_iter).collect();
    groups.join("-")
}

/// The written symbols of a line: its data, then its parity.
fn written(number: usize, size: Size, row: &Row) -> [u8; LINE_CHARS] {
    let mut carried = [0; rs::CARRIED];
    carried[..UNWRITTEN].copy_from_slice(&unwritten(number, size.total));
    crockford::to_symbols(row, &mut carried[UNWRITTEN..]);
    let mut symbols = [0; LINE_CHARS];
    symbols[..DATA_CHARS].copy_from_slice(&carried[UNWRITTEN..]);
    symbols[DATA_CHARS..].copy_from_slice(&rs::parity(&carried));
    symbols
}

/// A paper block that a message was read from.
#[derive(Debug)]
pub struct Paper {
    lines: Vec<Line>,
    readings: Readings,
    message: Vec<u8>,
    /// Lines that corroborate the message beyond the *D* it needs: readings
    /// that agree with it, and unread or misread lines close to it.
    spare: usize,
}

/// A paper block that no message could be read from. Its `Display` lists the
/// lines to check.
#[derive(Debug)]
pub struct Unreadable {
    lines: Vec<Line>,
    why: Why,
}

/// Why no message could be read from a block.
#[derive(Debug)]
enum Why {
    /// The block has more than [`MAX_BLOCK_LINES`] lines. None are kept.
    TooLong,
    /// Too few lines could be read to determine the message's size: none, in
    /// a block without lines.
    NoSize,
    /// Fewer lines were read than the message has data lines.
    TooFew(Readings),
}

impl Paper {
    /// Reads a paper block. `text` is what follows the BEGIN line, which was
    /// line `begin` of the input (see [`crate::label::find_begin`]).
    ///
    /// Errors if the block is too long, or if too few of its lines could be
    /// read: nothing is guessed to make a message.
    pub fn read(mut text: &[u8], begin: usize) -> Result<Paper, Unreadable> {
        let mut lines = Vec::new();
        let mut line = Vec::new();
        // The block ends at its END line, another block's BEGIN line, or EOF.
        // (Reading from memory doesn't fail.)
        for input in begin + 1.. {
            if !label::read_line(&mut text, &mut line).unwrap_or(false) {
                break;
            }
            let line = String::from_utf8_lossy(&line);
            let label = Label::of_line(&line);
            if matches!(label, Some((Edge::End, Label::Paper) | (Edge::Begin, _))) {
                break;
            }
            lines.extend(Line::new(input, &line));
            if lines.len() > MAX_BLOCK_LINES {
                lines.clear();
                let why = Why::TooLong;
                return Err(Unreadable { lines, why });
            }
        }
        Paper::of_lines(lines)
    }

    fn of_lines(lines: Vec<Line>) -> Result<Paper, Unreadable> {
        let Some(readings) = Readings::find(&lines) else {
            let why = Why::NoSize;
            return Err(Unreadable { lines, why });
        };
        let Some(solved) = readings.solve(&lines) else {
            let why = Why::TooFew(readings);
            return Err(Unreadable { lines, why });
        };
        Ok(Paper {
            spare: solved.spare(readings.size),
            message: solved.message,
            lines,
            readings,
        })
    }

    /// The most likely message, in the form that [`encode`] takes: of those
    /// the lines allow, the one that the most lines corroborate. The caller
    /// must authenticate it. There is no second candidate.
    pub fn message(&self) -> &[u8] {
        &self.message
    }

    /// Error-message suffix for a message that failed authentication: whether
    /// misreading is a likely cause, and if so which lines to check.
    pub fn suspicion(&self) -> String {
        if self.spare > 0 {
            return format!(
                ". It was probably read from the paper correctly ({} spare {lines} {agree} with \
                 it), so suspect the key, the offset or tampering, not a copying mistake",
                self.spare,
                lines = plural(self.spare, "line", "lines"),
                agree = plural(self.spare, "agrees", "agree"),
            );
        }
        let lines = list(&self.lines, Some(&self.readings), true);
        let check = if lines.is_empty() {
            String::new()
        } else {
            format!(". Check these lines against the paper:{lines}")
        };
        format!(
            ". It may also have been misread from the paper: no spare line agrees with \
             it{check}"
        )
    }
}

impl Unreadable {
    fn readings(&self) -> Option<&Readings> {
        match &self.why {
            Why::TooFew(readings) => Some(readings),
            Why::TooLong | Why::NoSize => None,
        }
    }
}

impl fmt::Display for Unreadable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = Label::Paper;
        let summary = match &self.why {
            Why::TooLong => {
                return write!(
                    f,
                    "the {what} block has more than {MAX_BLOCK_LINES} lines, and the longest \
                     message has {MAX_LINES}, so it was not read"
                );
            }
            Why::NoSize if self.lines.is_empty() => return write!(f, "the {what} block is empty"),
            // "Too few", not "none": some may read under an assumed size
            // without settling it.
            Why::NoSize => {
                format!("too few lines of this {what} could be read to tell how many it has")
            }
            Why::TooFew(readings) => format!(
                "only {} of the {} lines of this {what} could be read, and it takes {}",
                readings.lines_read(),
                readings.size.total,
                readings.size.data
            ),
        };
        write!(
            f,
            "{summary}. Check these lines against the paper, correct them and try again \
             (nothing changes until a message is authenticated):{}",
            list(&self.lines, self.readings(), false)
        )
    }
}

impl std::error::Error for Unreadable {}

/// Lists the unreadable lines of a block, one per line, plus (if `doubtful`)
/// those read at a cost of [`DOUBTFUL`] or more. `readings` is `None` if the
/// message's size couldn't be determined.
fn list(lines: &[Line], readings: Option<&Readings>, doubtful: bool) -> String {
    // Keyed by the (possible) message line number, for sorting.
    let mut items: Vec<(usize, String)> = Vec::new();
    // Message lines read, message lines unaccounted for, and each block
    // line's possible numbers (its position, if there are no readings).
    let (have, mut unaccounted, implied) = match readings {
        Some(readings) => {
            let have = readings.numbers_read();
            let all = 0..readings.size.total;
            let unaccounted: BTreeSet<usize> = all.filter(|n| !have.contains(n)).collect();
            (have, unaccounted, readings.implied_numbers())
        }
        None => {
            let implied = (0..lines.len()).map(|i| vec![i]).collect();
            (BTreeSet::new(), BTreeSet::new(), implied)
        }
    };
    let mut last = 0;
    for (i, line) in lines.iter().enumerate() {
        let input = line.input;
        match readings.and_then(|readings| readings.each[i].as_ref()) {
            Some(reading) => {
                last = reading.number;
                if doubtful && reading.cost >= DOUBTFUL {
                    items.push((
                        last,
                        format!(
                            "paper line {} (input line {input}): could barely be read{}",
                            last + 1,
                            line.problems()
                        ),
                    ));
                }
            }
            None => {
                let mut places: Vec<usize> = implied[i].clone();
                places.retain(|number| !have.contains(number));
                places.sort_unstable();
                let place = match places.as_slice() {
                    [] => format!("input line {input} (not one of the missing lines?)"),
                    [n] => format!("paper line {} (input line {input})", n + 1),
                    [a, .., b] => {
                        format!("paper line {} or {} (input line {input})", a + 1, b + 1)
                    }
                };
                for number in &places {
                    unaccounted.remove(number);
                }
                last = places.first().copied().unwrap_or(last);
                items.push((
                    last,
                    format!("{place}: could not be read{}", line.problems()),
                ));
            }
        }
    }
    for number in unaccounted {
        items.push((
            number,
            format!("paper line {}: not in the input", number + 1),
        ));
    }
    items.sort_by_key(|&(number, _)| number);

    let mut list = String::new();
    for (_, item) in items.iter().take(MAX_LISTED) {
        list.push_str("\n  ");
        list.push_str(item);
    }
    if items.len() > MAX_LISTED {
        list.push_str(&format!("\n  (and {} more)", items.len() - MAX_LISTED));
    }
    list
}

#[cfg(test)]
mod tests {
    use super::line::Reading;
    use super::*;
    use crate::label::Armor;
    use crate::testutil::{Rng, sample};

    pub fn lines_of(block: &str) -> Vec<String> {
        block
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with("---"))
            .map(str::to_string)
            .collect()
    }

    pub fn block_of(lines: &[String]) -> String {
        let label = Label::Paper;
        format!("{}\n{}\n{}\n", label.begin(), lines.join("\n"), label.end())
    }

    /// Reads the first block in `text`, which must be a paper block.
    fn find(text: &str) -> Result<Paper, Unreadable> {
        let mut rest = text.as_bytes();
        match label::find_begin(&mut rest) {
            Ok((Label::Paper, begin)) => Paper::read(rest, begin),
            other => panic!("not a paper block: {other:?}"),
        }
    }

    pub fn found(text: &str) -> Paper {
        find(text).expect("enough lines for a message")
    }

    fn unread(text: &str) -> Unreadable {
        find(text).expect_err("too few lines for a message")
    }

    /// The message of a block, asserting that every line read agrees with it.
    fn read(text: &str) -> Vec<u8> {
        let paper = found(text);
        assert_eq!(
            paper.readings.size.data + paper.spare,
            paper.readings.rank().len(),
            "{text}"
        );
        paper.message
    }

    fn each(paper: &Paper) -> &[Option<Reading>] {
        &paper.readings.each
    }

    fn reading(paper: &Paper, i: usize) -> &Reading {
        each(paper)[i].as_ref().expect("a line that was read")
    }

    impl Paper {
        fn lines_read(&self) -> usize {
            self.readings.lines_read()
        }
    }

    impl Unreadable {
        fn lines_read(&self) -> usize {
            self.readings().map_or(0, Readings::lines_read)
        }
    }

    fn lines_read(block: &Result<Paper, Unreadable>) -> usize {
        match block {
            Ok(paper) => paper.lines_read(),
            Err(unreadable) => unreadable.lines_read(),
        }
    }

    /// `line` with the characters at `places` (indices ignoring hyphens) each
    /// replaced by a different symbol.
    pub fn misread(rng: &mut Rng, line: &str, places: &[usize]) -> String {
        replace(line, places, |c| {
            crockford::character(crockford::value(c).unwrap() ^ (1 + rng.below(31) as u8))
        })
    }

    /// `line` with the characters at `places` (indices ignoring hyphens) mapped
    /// through `with`.
    pub fn replace(line: &str, places: &[usize], mut with: impl FnMut(char) -> char) -> String {
        let mut at = 0;
        line.chars()
            .map(|c| {
                if c == '-' {
                    return c;
                }
                at += 1;
                if places.contains(&(at - 1)) {
                    with(c)
                } else {
                    c
                }
            })
            .collect()
    }

    pub fn misread_some(rng: &mut Rng, line: &str, count: usize) -> String {
        let places = rng.choose(LINE_CHARS, count);
        misread(rng, line, &places)
    }

    /// Line `number` of a random message of the same size, with `errors`
    /// characters misread.
    fn line_of_another(rng: &mut Rng, size: Size, number: usize, errors: usize) -> String {
        let row = rng.bytes(LINE_BYTES).try_into().unwrap();
        let line = encode_line(number, size, &row);
        misread_some(rng, &line, errors)
    }

    /// FNV-1a, for text too long to write out.
    fn checksum(text: &str) -> u64 {
        text.bytes().fold(0xCBF2_9CE4_8422_2325, |hash, b| {
            (hash ^ u64::from(b)).wrapping_mul(0x100_0000_01B3)
        })
    }

    /// Expected output comes from an independent implementation with table-free
    /// multiplication.
    #[test]
    fn known_vectors() {
        let data: Vec<u8> = (0..30).collect();
        assert_eq!(
            encode(&data),
            "\
--- BEGIN PAPER PADDY MESSAGE ---
000G-40R4-0M30-E209-JMM2-SZSB
185G-R38E-1W81-24GK-WCHJ-F8PG
2GAH-C5RR-34D1-P70X-63V8-094C
3RFH-G68J-2C60-T1G7-8VYR-PYBQ
50MG-M2RW-3QZF-Z851-WGXH-TFD2

48HG-818P-2ZME-KENV-J8R1-CR2S
--- END PAPER PADDY MESSAGE ---
"
        );
        assert_eq!(
            encode(&sample(160)),
            "\
--- BEGIN PAPER PADDY MESSAGE ---
003G-W5GX-4GP3-6EJ2-AJ7W-ARYV
9585-GQV6-DSTQ-S14B-K6Y1-3YZZ
JADA-3A5G-PYZC-DKEM-X4VH-BEJG
VKHY-NWQS-0040-Y5GY-W62R-FVJ2
4MP3-8ET2-998N-GR37-KHXH-1NX6

DSV7-V14C-JEDA-5ADG-BN7C-36RK
Q2ZW-DKPN-VKJE-QWQT-FSTR-C77F
0441-05RY-4RPK-8F23-A89R-KEK6
9995-JR38-DXV7-X1CC-9FS2-FYVB
JJDT-5ANH-Q30C-FKPP-PEJY-VN3E

VQJE-SWZT-084H-060Z-RSV9-67BE
4RQ3-AF24-9D95-MRB8-9ZBC-6FPD
E1VQ-X1MD-JJEA-7ANJ-B8YZ-6980
Q70C-HKYP-VVJY-SX7V-F3TF-WZ5S
0851-2610-4WQ3-CFA4-HVXV-SSRT

9H9N-MRK9-E1W7-Z1ME-N684-TFHY
HDQB-GC88-TQXR-CKEM-F4KD-W11V
AC45-KC7R-W79Z-E44J-R8PJ-DQXY
FSA6-Y9TA-55Z7-AVAJ-NFPS-NC48
--- END PAPER PADDY MESSAGE ---
"
        );
        for (lines, expected) in [
            (1, 0xDA0C_53A3_100E_9B8D),
            (32, 0xE6CD_E71C_7729_1350),
            (238, 0x054A_3E6E_2EDE_792C),
        ] {
            let block = encode(&sample(lines * LINE_BYTES));
            assert_eq!(checksum(&block), expected, "{lines} lines");
        }
    }

    #[test]
    #[should_panic(expected = "a message of 15 bytes doesn't fit on paper")]
    fn a_message_is_a_whole_number_of_lines() {
        encode(&sample(15));
    }

    #[test]
    fn every_number_of_lines_round_trips() {
        for lines in 1..=MAX_DATA_LINES {
            let data = sample(lines * LINE_BYTES);
            let block = encode(&data);
            let paper = found(&block);
            assert_eq!(paper.message(), data, "{lines} lines");
            assert_eq!(paper.spare, 2 + lines.div_ceil(16));
            assert_eq!(lines_of(&block).len(), lines + paper.spare);
        }
    }

    #[test]
    fn the_number_of_lines_gives_the_number_of_data_lines() {
        let totals: Vec<usize> = (1..=MAX_DATA_LINES)
            .map(|d| Size::of_data(d).total)
            .collect();
        assert!(totals.is_sorted_by(|a, b| a < b));
        assert_eq!((totals[0], totals[15], totals[16]), (4, 19, 21));
        for total in 0..1024 {
            let size = Size::of_total(total);
            assert_eq!(size.is_some(), totals.contains(&total), "{total}");
            assert!(size.is_none_or(|size| size == Size::of_data(size.data)));
        }
    }

    #[test]
    fn lines_are_laid_out_to_be_copied() {
        let block = encode(&sample(160));
        let mut lines = block.lines().skip(1);
        for n in 1..=19 {
            let line = lines.next().unwrap();
            let groups: Vec<&str> = line.split('-').collect();
            assert!(groups.len() == 6 && groups.iter().all(|g| g.len() == 4));
            assert!(
                groups
                    .concat()
                    .bytes()
                    .all(|b| crockford::ALPHABET.contains(&b))
            );
            if n % 5 == 0 {
                assert_eq!(lines.next(), Some(""));
            }
        }
        assert_eq!(lines.next(), Some("--- END PAPER PADDY MESSAGE ---"));
        assert_eq!(lines_of(&block).concat().replace('-', "").len(), 456);
    }

    #[test]
    fn tolerates_transcription() {
        let data = sample(1000);
        let block = encode(&data);
        let lines = lines_of(&block);
        let text = lines.concat();
        for symbol in crockford::ALPHABET {
            assert!(text.contains(*symbol as char), "{}", *symbol as char);
        }

        let map = |f: &dyn Fn(&str) -> String| {
            let lines: Vec<String> = lines.iter().map(|line| f(line)).collect();
            assert_ne!(lines.concat(), text);
            read(&block_of(&lines))
        };
        assert_eq!(map(&str::to_lowercase), data);
        for (digit, letter) in [
            ('0', "O"),
            ('0', "o"),
            ('1', "I"),
            ('1', "i"),
            ('1', "L"),
            ('1', "l"),
        ] {
            assert_eq!(map(&|line| line.replace(digit, letter)), data, "{letter}");
        }
        // Dashes of any kind between the groups, or whitespace.
        let separators = [
            " ", "\t", " - ", "--", "\u{2013}", "\u{2014}", "\u{2212}", "\u{AD}",
        ];
        for between in separators {
            assert_eq!(map(&|line| line.replace('-', between)), data, "{between:?}");
        }
        assert_eq!(map(&|line| format!("  -{line}-- \r")), data);
        for group in 0..GROUPS {
            let without = |line: &str| {
                let mut groups: Vec<&str> = line.split('-').collect();
                groups.remove(group);
                groups.join("-")
            };
            assert_eq!(map(&without), data, "group {group}");
            let twice = |line: &str| {
                let mut groups: Vec<&str> = line.split('-').collect();
                groups.insert(group, groups[group]);
                groups.join("-")
            };
            assert_eq!(map(&twice), data, "group {group}");
        }
        // Separator placement doesn't matter to a line with all 24 characters.
        assert_eq!(map(&|line| line.replace('-', "")), data);
        assert_eq!(map(&|line| line.replacen('-', "", 3)), data);
        assert_eq!(
            map(&|line| line.chars().flat_map(|c| [c, ' ']).collect::<String>()),
            data
        );
        // But a missing character is only found by its group: without
        // separators, the line is unreadable.
        let short = |line: &str| format!("{}{}", &line[..6], &line[7..]);
        for between in separators {
            let separated = |line: &str| short(line).replace('-', between);
            assert_eq!(map(&separated), data, "{between:?}");
        }
        let run_together: Vec<String> = lines
            .iter()
            .map(|line| short(line).replace('-', ""))
            .collect();
        let unreadable = unread(&block_of(&run_together));
        assert_eq!(unreadable.lines_read(), 0);
        let report = unreadable.to_string();
        assert!(
            report.contains("could not be read; 1 group instead of 6"),
            "{report}"
        );
        // Blank lines and lines of only dashes are skipped.
        assert_eq!(map(&|line| format!("\n{line}\n \n------\n")), data);
        for ending in ["\r\n", "\r"] {
            assert_eq!(read(&block.replace('\n', ending)), data, "{ending:?}");
        }
        let mail = format!("Hi Bob,\n\nBEGIN\nhere you go:\n\n{block}\n-- \nAlice\n");
        assert_eq!(read(&mail), data);
        let endless = block.replace(&Label::Paper.end(), "");
        assert_eq!(read(&endless), data);
        // Without an END line, the next block's BEGIN line ends it.
        let key = Armor::Key.label();
        for next in [
            encode(&sample(50)),
            format!("{}\nAAAA\n{}\n", key.begin(), key.end()),
        ] {
            assert_eq!(read(&format!("{endless}\n{next}")), data);
        }
    }

    #[test]
    fn lines_are_numbered_as_in_the_input() {
        let block = encode(&sample(160));
        let inputs = |text: &str| -> Vec<usize> {
            found(text).lines.iter().map(|line| line.input).collect()
        };
        // Blank lines aren't block lines, but count as input lines.
        let expected: Vec<usize> = (2..24).filter(|n| n % 6 != 1).collect();
        assert_eq!(inputs(&block), expected);
        let later: Vec<usize> = expected.iter().map(|n| n + 3).collect();
        assert_eq!(inputs(&format!("Hi Bob,\r\n\n\n{block}")), later);
        for ending in ["\r\n", "\r"] {
            assert_eq!(inputs(&block.replace('\n', ending)), expected, "{ending:?}");
        }
    }

    #[test]
    fn labels_are_enough_to_find_the_block() {
        let data = sample(160);
        let lines = lines_of(&encode(&data)).join("\n");
        for (begin, end) in [
            ("begin paper paddy message", "end"),
            ("BEGN PAPER PADDY MESAGE", "END PAPER PADY MESSAGE"),
            ("-- Begin Paper Paddy Message --", ""),
        ] {
            let text = format!("{begin}\n{lines}\n{end}\n");
            assert_eq!(read(&text), data, "{text}");
        }
    }

    #[test]
    fn every_line_can_have_four_errors_or_eight_erasures() {
        let mut rng = Rng::new(1);
        for (d, rounds) in [(3, 20), (16, 5), (100, 1)] {
            let data = rng.bytes(d * LINE_BYTES);
            let lines = lines_of(&encode(&data));
            for _ in 0..rounds {
                for erasures in [0, 2, 4, 6, 8] {
                    let damaged: Vec<String> = lines
                        .iter()
                        .enumerate()
                        .map(|(i, line)| {
                            let errors = (8 - erasures) / 2;
                            let places = rng.choose(LINE_CHARS, errors + erasures);
                            let line = misread(&mut rng, line, &places[..errors]);
                            let unknown = ['?', 'U', 'u', '*', '\u{FFFD}'][i % 5];
                            replace(&line, &places[errors..], |_| unknown)
                        })
                        .collect();
                    assert_eq!(read(&block_of(&damaged)), data);
                }
            }
        }
    }

    #[test]
    fn lines_make_up_for_each_other() {
        let mut rng = Rng::new(2);
        for d in [1, 2, 16, 17, 60, 238] {
            let data = rng.bytes(d * LINE_BYTES);
            let lines = lines_of(&encode(&data));
            let spare = lines.len() - d;
            for _ in 0..10 {
                let lost = rng.choose(lines.len(), spare);
                let kept = |i: &usize| !lost.contains(i);
                let indices = 0..lines.len();
                let damaged: Vec<String> = indices
                    .clone()
                    .map(|i| {
                        if kept(&i) {
                            lines[i].clone()
                        } else {
                            "????".into()
                        }
                    })
                    .collect();
                let paper = found(&block_of(&damaged));
                assert_eq!(paper.message(), data);
                assert_eq!(paper.spare, 0);
                let damaged: Vec<String> = indices.filter(kept).map(|i| lines[i].clone()).collect();
                assert_eq!(read(&block_of(&damaged)), data);
                unread(&block_of(&damaged[1..]));
            }
        }
    }

    #[test]
    fn misplaced_lines_say_where_they_belong() {
        let mut rng = Rng::new(3);
        for d in [16, 40, 238] {
            let data = rng.bytes(d * LINE_BYTES);
            // Two errors per line leave enough capacity to correct the line
            // number too.
            let lines: Vec<String> = lines_of(&encode(&data))
                .iter()
                .map(|line| misread_some(&mut rng, line, 2))
                .collect();
            let check = |lines: &[String], unread: usize| {
                let paper = found(&block_of(lines));
                assert_eq!(paper.message(), data);
                assert_eq!(each(&paper).iter().filter(|r| r.is_none()).count(), unread);
                paper
            };
            for at in [0, 1, 7, lines.len() - 2] {
                let mut changed = lines.clone();
                changed.remove(at);
                let paper = check(&changed, 0);
                // With a line skipped, every later one is a place off, but
                // consistently, so none costs more than its two errors: not
                // even the last, which has a neighbour on one side only.
                let costs: Vec<usize> = each(&paper).iter().flatten().map(|r| r.cost).collect();
                assert!(costs.iter().all(|&cost| cost == 4), "{costs:?}");
                let mut changed = lines.clone();
                changed.insert(at, lines[at].clone());
                check(&changed, 0);
                let mut changed = lines.clone();
                changed.swap(at, at + 1);
                let paper = check(&changed, 0);
                let number = |i: usize| reading(&paper, i).number;
                assert_eq!((number(at), number(at + 1)), (at + 1, at));
                let mut changed = lines.clone();
                changed.insert(at, "(page 2)".into());
                check(&changed, 1);
            }
            let order = rng.choose(lines.len(), lines.len());
            let shuffled: Vec<String> = order
                .iter()
                .map(|&i| lines_of(&encode(&data))[i].clone())
                .collect();
            check(&shuffled, 0);
        }
    }

    #[test]
    fn unread_lines_are_tried_where_their_neighbors_imply() {
        let mut rng = Rng::new(4);
        let data = rng.bytes(160);
        let lines = lines_of(&encode(&data));
        let mut changed = lines.clone();
        // Four errors leave no capacity for the number.
        changed[9] = misread_some(&mut rng, &lines[9], 4);
        changed.remove(3);
        let size = Size::of_data(16);
        let line = Line::new(1, &changed[8]).unwrap();
        assert_eq!(line.read(8, Some(size.total)), None);
        let paper = found(&block_of(&changed));
        let reading = reading(&paper, 8);
        assert_eq!((reading.number, reading.cost), (9, 8));
        assert_eq!(paper.spare, 2);
        assert_eq!(paper.message(), data);
    }

    /// `line` with 8 characters erased: as many as a line can be read with.
    fn faint(rng: &mut Rng, line: &str) -> String {
        let places = rng.choose(LINE_CHARS, rs::PARITY);
        replace(line, &places, |_| '?')
    }

    /// The lines `kept` of `lines`, in that order, with those in
    /// `faint_ones` made faint (see [`faint`]).
    fn copied(
        rng: &mut Rng,
        lines: &[String],
        kept: &[usize],
        faint_ones: &[usize],
    ) -> Vec<String> {
        kept.iter()
            .map(|&number| match faint_ones.contains(&number) {
                true => faint(rng, &lines[number]),
                false => lines[number].clone(),
            })
            .collect()
    }

    /// A line with 8 erasures reads at whatever number it is tried at, as a
    /// different line each time, so the settled lines around it decide which
    /// it is.
    #[test]
    fn lines_that_cannot_say_which_they_are_go_by_their_neighbors() {
        let mut rng = Rng::new(16);
        // 7 lines of data, and 3 of parity.
        let data = rng.bytes(7 * LINE_BYTES);
        let lines = lines_of(&encode(&data));
        assert_eq!(lines.len(), 10);
        let numbers = |paper: &Paper| -> Vec<Option<usize>> {
            let readings = each(paper).iter();
            readings.map(|r| r.as_ref().map(|r| r.number)).collect()
        };

        // Two lines skipped, and two faint ones at the end: 8 of 10, where
        // it takes 7.
        let kept = [0, 3, 4, 5, 6, 7, 8, 9];
        let block = copied(&mut rng, &lines, &kept, &[8, 9]);
        // On its own, a faint line is whichever line it is tried as.
        let last = Line::new(1, &block[7]).unwrap();
        for number in [7, 9] {
            let reading = last.read(number, Some(10)).unwrap();
            assert_eq!((reading.number, reading.cost), (number, 8));
        }
        let paper = found(&block_of(&block));
        assert_eq!(numbers(&paper), kept.map(Some));
        assert_eq!(paper.message(), data);
        assert_eq!(paper.spare, 1);

        // A faint line's alternative readings don't count as more lines.
        // Without one of the others, these are 7 lines in 9 readings: a
        // message, with nothing to spare.
        let fewer: Vec<String> = block[1..].to_vec();
        let paper = found(&block_of(&fewer));
        let could_be = &paper.readings.others;
        assert_eq!(could_be.iter().flatten().count(), 2);
        assert_eq!((paper.lines_read(), paper.spare), (7, 0));
        assert_eq!(paper.message(), data);
        // Without two, they are 6: two readings of one line don't make 7.
        let unreadable = unread(&block_of(&fewer[1..]));
        assert_eq!(unreadable.lines_read(), 6);
        let report = unreadable.to_string();
        assert!(report.contains("only 6 of the 10 lines"), "{report}");
        assert!(!report.contains("paper line 9"), "{report}");

        // No line to spare, and the faint one in the middle: the lines on
        // either side of it leave it one number.
        let kept = [3, 4, 5, 6, 7, 8, 9];
        let block = copied(&mut rng, &lines, &kept, &[5]);
        let paper = found(&block_of(&block));
        assert_eq!(numbers(&paper), kept.map(Some));
        assert_eq!(paper.message(), data);
        assert_eq!(paper.spare, 0);

        // One line skipped anywhere, and three faint ones anywhere else. A
        // faint line beside the gap could be the line on either side of it:
        // each is tried, and the other lines corroborate one.
        for _ in 0..40 {
            let chosen = rng.choose(10, 4);
            let kept: Vec<usize> = (0..10).filter(|number| *number != chosen[0]).collect();
            let block = copied(&mut rng, &lines, &kept, &chosen[1..]);
            let paper = found(&block_of(&block));
            assert_eq!(paper.message(), data, "{chosen:?}");
            assert_eq!(paper.spare, 2, "{chosen:?}");
        }
    }

    /// Deciding between a line's alternative readings takes a spare line:
    /// without one, each yields a message, and only the key could say which
    /// was sent.
    #[test]
    fn what_else_a_line_could_be_is_for_the_other_lines_to_say() {
        let mut rng = Rng::new(17);
        let data = rng.bytes(7 * LINE_BYTES);
        let truth: Vec<Row> = data.as_chunks().0.to_vec();
        let lines = lines_of(&encode(&data));

        // A faint line with a line skipped on either side of it: it could be
        // any of the three.
        let kept = [0, 1, 3, 5, 6, 7, 8, 9];
        let block = copied(&mut rng, &lines, &kept, &[3, 9]);
        let paper = found(&block_of(&block));
        let readings = &paper.readings;
        let mut could_be: Vec<usize> = (readings.each[2].iter())
            .chain(&readings.others[2])
            .map(|reading| reading.number)
            .collect();
        could_be.sort_unstable();
        assert_eq!(could_be, [2, 3, 4]);
        // Its reading is the wrong one: the least of them, which is also
        // where it is in the block.
        assert_eq!(reading(&paper, 2).number, 2);
        let right = (readings.others[2].iter()).find(|reading| reading.number == 3);
        assert_eq!(right.map(|reading| reading.row), Some(truth[3]));
        // But only the message built from the right one has a spare line to
        // corroborate it.
        assert_eq!(paper.message(), data);
        assert_eq!(paper.spare, 1);
        // Alternative readings don't count as lines read.
        assert_eq!(readings.lines_read(), 8);

        // Without the last line, each of the three yields a message that
        // nothing corroborates. The first is taken.
        let paper = found(&block_of(&block[..7]));
        assert_eq!(paper.spare, 0);
        assert_ne!(paper.message(), data);
        assert!(paper.suspicion().contains("no spare line agrees"));
    }

    /// With 4 wrong characters each, no line has capacity left to give the
    /// message's line count, but all read once the right count is tried.
    #[test]
    fn too_few_lines_are_reported_as_the_lines_that_they_are() {
        let mut rng = Rng::new(18);
        let data = rng.bytes(7 * LINE_BYTES);
        let lines = lines_of(&encode(&data));
        let present: Vec<String> = lines[..6]
            .iter()
            .map(|line| misread_some(&mut rng, line, 4))
            .collect();
        let unreadable = unread(&block_of(&present));
        assert_eq!(unreadable.lines_read(), 6);
        let report = unreadable.to_string();
        let (summary, list) = report.split_once('\n').unwrap();
        assert!(
            summary.starts_with(
                "only 6 of the 10 lines of this PAPER PADDY MESSAGE could be read, and it takes 7"
            ),
            "{summary}"
        );
        assert_eq!(
            list.lines().map(str::trim).collect::<Vec<_>>(),
            [
                "paper line 7: not in the input",
                "paper line 8: not in the input",
                "paper line 9: not in the input",
                "paper line 10: not in the input",
            ]
        );
        let mut enough = present.clone();
        enough.push(misread_some(&mut rng, &lines[6], 4));
        assert_eq!(read(&block_of(&enough)), data);

        // Two lines don't settle the size, and without one no line is
        // reported as missing.
        let report = unread(&block_of(&present[..2])).to_string();
        assert!(
            report.starts_with("too few lines of this PAPER PADDY MESSAGE could be read"),
            "{report}"
        );
        assert!(!report.contains("not in the input"), "{report}");
    }

    #[test]
    fn a_block_is_no_longer_than_a_message_could_make_it() {
        let data = sample(MAX_LEN);
        let lines = lines_of(&encode(&data));
        assert_eq!(lines.len(), MAX_LINES);
        let twice: Vec<String> = lines
            .iter()
            .flat_map(|line| [line, line])
            .cloned()
            .collect();
        assert_eq!(twice.len(), MAX_BLOCK_LINES);
        assert_eq!(read(&block_of(&twice)), data);

        // Blank lines don't count. One line more, and none is kept.
        let mut more = twice.clone();
        more.insert(100, String::new());
        assert_eq!(read(&block_of(&more)), data);
        more.push(lines[0].clone());
        let unreadable = unread(&block_of(&more));
        assert!(unreadable.lines.is_empty());
        let report = unreadable.to_string();
        assert!(
            report.contains("has more than 510 lines, and the longest message has 255"),
            "{report}"
        );

        // Endless input isn't read past the limit, even of lines that are as
        // costly to align as a line gets.
        let costly = "0123R-4567S-89ABT-CDEF-GHJK-MNPQ";
        assert_eq!(Line::new(1, costly).unwrap().ways(), 125);
        let endless = format!("{costly}\n").repeat(100_000);
        let label = Label::Paper.begin();
        let unreadable = unread(&format!("{label}\n{endless}"));
        assert!(matches!(unreadable.why, Why::TooLong) && unreadable.lines.is_empty());
    }

    #[test]
    fn a_miscorrected_line_is_left_out() {
        let mut rng = Rng::new(6);
        let data = rng.bytes(160);
        let size = Size::of_data(16);
        let lines = lines_of(&encode(&data));
        for number in 0..lines.len() {
            let mut changed = lines.clone();
            for line in &mut changed {
                *line = misread_some(&mut rng, line, 3);
            }
            changed[number] = line_of_another(&mut rng, size, number, 4);
            let paper = found(&block_of(&changed));
            assert_eq!(reading(&paper, number).cost, 8);
            // Read but not trusted: all the others agree.
            assert_eq!(paper.lines_read(), 19);
            assert_eq!(paper.message(), data);
            assert_eq!(paper.spare, 2);
            assert!(
                paper.suspicion().contains("2 spare lines agree"),
                "{}",
                paper.suspicion()
            );

            // Likewise with only one spare line.
            let lost = if number < 2 { [2, 3] } else { [0, 1] };
            let fewer: Vec<String> = (0..19)
                .filter(|i| !lost.contains(i))
                .map(|i| changed[i].clone())
                .collect();
            let paper = found(&block_of(&fewer));
            assert_eq!(paper.message(), data);
            assert_eq!(paper.spare, 0);
            let suspicion = paper.suspicion();
            assert!(
                suspicion.contains(&format!("paper line {} (", number + 1))
                    && suspicion.contains("could barely be read"),
                "{suspicion}"
            );
        }
        // Two wrong lines that read at low cost (0 and 2).
        let mut changed = lines.clone();
        changed[2] = line_of_another(&mut rng, size, 2, 0);
        changed[11] = line_of_another(&mut rng, size, 11, 1);
        let paper = found(&block_of(&changed));
        assert_eq!(paper.message(), data);
        assert_eq!(paper.spare, 1);
        // With three, no spare line identifies them. But they have the highest
        // cost, so they are dropped first.
        changed[7] = line_of_another(&mut rng, size, 7, 4);
        changed[2] = line_of_another(&mut rng, size, 2, 4);
        changed[11] = line_of_another(&mut rng, size, 11, 4);
        let paper = found(&block_of(&changed));
        assert_eq!(paper.spare, 0);
        assert_eq!(paper.message(), data);
        // If they cost no more than the others, nothing identifies them, and
        // the result is a different message.
        changed[7] = line_of_another(&mut rng, size, 7, 0);
        changed[2] = line_of_another(&mut rng, size, 2, 0);
        changed[11] = line_of_another(&mut rng, size, 11, 0);
        let paper = found(&block_of(&changed));
        assert_eq!(paper.spare, 0);
        assert_ne!(paper.message(), data);
    }

    /// Wrong lines of zero cost are found wherever they are, given two spare
    /// lines for each.
    #[test]
    fn wrong_lines_that_look_right_are_outvoted() {
        let mut rng = Rng::new(13);
        for d in [16, 40, 100, 238] {
            let size = Size::of_data(d);
            let spare = size.total - d;
            let data = rng.bytes(d * LINE_BYTES);
            let lines = lines_of(&encode(&data));
            // By default a message is built from the first lines.
            let first: Vec<usize> = (0..spare / 2).collect();
            for wrong in [vec![0], first, rng.choose(size.total, spare / 2)] {
                let mut changed = lines.clone();
                for &number in &wrong {
                    changed[number] = line_of_another(&mut rng, size, number, 0);
                }
                let paper = found(&block_of(&changed));
                assert_eq!(paper.message(), data, "{d} lines: {wrong:?}");
                assert_eq!(paper.spare, spare - wrong.len());

                // Remove lines until two spare ones per wrong line are left.
                let missing = spare - 2 * wrong.len();
                let kept: Vec<String> = (0..size.total)
                    .filter(|number| wrong.contains(number) || *number < size.total - missing)
                    .map(|number| changed[number].clone())
                    .collect();
                if kept.len() == size.total - missing {
                    let paper = found(&block_of(&kept));
                    assert_eq!(paper.message(), data, "{d} lines: {wrong:?}");
                    assert_eq!(paper.spare, wrong.len());
                }
            }
        }

        // High-cost wrong lines use up no spare lines: they are dropped first.
        for (d, doubtful, wrong) in [(16, 1, 1), (40, 1, 2), (100, 3, 3)] {
            let size = Size::of_data(d);
            let data = rng.bytes(d * LINE_BYTES);
            let mut changed = lines_of(&encode(&data));
            for (number, line) in changed.iter_mut().enumerate().take(wrong + doubtful) {
                let errors = if number < wrong { 0 } else { 4 };
                *line = line_of_another(&mut rng, size, number, errors);
            }
            let paper = found(&block_of(&changed));
            assert_eq!(paper.message(), data, "{d} lines");
            assert_eq!(paper.spare, size.total - d - wrong - doubtful);
        }
    }

    #[test]
    fn unrelated_lines_are_one_message() {
        let mut rng = Rng::new(7);
        for d in [4, 16, 80] {
            let size = Size::of_data(d);
            let lines: Vec<String> = (0..size.total)
                .map(|number| {
                    let row = rng.bytes(LINE_BYTES).try_into().unwrap();
                    encode_line(number, size, &row)
                })
                .collect();
            let paper = found(&block_of(&lines));
            // With equal costs, it is built from the first D lines.
            let first: Vec<u8> = (0..d).flat_map(|i| reading(&paper, i).row).collect();
            assert_eq!(paper.message(), first);
            assert_eq!(paper.spare, 0);
        }
    }

    #[test]
    fn nothing_is_guessed_at() {
        let mut rng = Rng::new(8);
        let data = rng.bytes(160);
        let lines = lines_of(&encode(&data));
        let mut unread = 0;
        for round in 0..40 {
            let lost = rng.choose(19, 4);
            let mut changed = lines.clone();
            for &i in &lost[..3] {
                changed[i] = "lost".into();
            }
            // One error more than is correctable.
            changed[lost[3]] = misread_some(&mut rng, &lines[lost[3]], 5);
            let unreadable = match find(&block_of(&changed)) {
                // Occasionally that many errors decode as another line.
                Ok(paper) => {
                    assert_eq!(paper.lines_read(), 16);
                    assert_ne!(paper.message(), data);
                    continue;
                }
                Err(unreadable) => unreadable,
            };
            // The line is close to what it should be, which could corroborate
            // a message but not make one.
            assert_eq!(unreadable.lines_read(), 15, "round {round}");
            let report = unreadable.to_string();
            assert!(
                report.contains(&format!("paper line {} (", lost[3] + 1)),
                "{report}"
            );
            unread += 1;

            // Nor with a second such line in place of a lost one: the two
            // don't corroborate each other.
            changed[lost[2]] = misread_some(&mut rng, &lines[lost[2]], 5);
            let block = find(&block_of(&changed));
            if lines_read(&block) == 15 {
                let report = block.expect_err("too few lines").to_string();
                for line in [lost[2], lost[3]] {
                    assert!(
                        report.contains(&format!("paper line {} (", line + 1)),
                        "{report}"
                    );
                }
            }
        }
        assert!(unread > 30, "{unread}");
    }

    /// A miscorrected line with only one spare line: no line read identifies
    /// it. But it is still close to the true line, as are the unread lines.
    #[test]
    fn a_misread_line_is_told_by_what_it_is_close_to() {
        let mut rng = Rng::new(14);
        let data = rng.bytes(160);
        let truth: Vec<Row> = data.as_chunks().0.to_vec();
        let lines = lines_of(&encode(&data));
        // Every line uses the full correction capacity, so all cost the same.
        let mut changed: Vec<String> = lines
            .iter()
            .map(|line| misread_some(&mut rng, line, 4))
            .collect();
        // Five errors in the third line that happen to decode as another line.
        // It is among the first D lines.
        let read = |text: &str| Line::new(1, text)?.read(2, Some(19));
        changed[2] = std::iter::repeat_with(|| misread_some(&mut rng, &lines[2], 5))
            .find(|text| read(text).is_some_and(|reading| reading.number == 2))
            .unwrap();
        for (last, spare) in [
            ("lost".to_string(), 1),
            (misread_some(&mut rng, &lines[18], 6), 2),
        ] {
            changed[17] = "lost".into();
            changed[18] = last;
            let paper = found(&block_of(&changed));
            let reading = reading(&paper, 2);
            assert!(reading.row != truth[2] && reading.cost == rs::PARITY);
            assert_eq!(paper.lines_read(), 17);
            assert_eq!(paper.message(), data);
            assert_eq!(paper.spare, spare);
        }
        // Without that evidence (a line of another message isn't close to the
        // third line, and the last line is lost again), the first lines are
        // used.
        changed[2] = line_of_another(&mut rng, Size::of_data(16), 2, 4);
        changed[18] = "lost".into();
        let paper = found(&block_of(&changed));
        assert_eq!(paper.lines_read(), 17);
        assert_ne!(paper.message(), data);
        assert_eq!(paper.spare, 0);
    }

    #[test]
    fn noise_is_put_right() {
        let mut rng = Rng::new(9);
        for (d, rounds) in [(3, 100), (16, 200), (50, 40), (238, 4)] {
            for round in 0..rounds {
                let data = rng.bytes(d * LINE_BYTES);
                let lines: Vec<String> = lines_of(&encode(&data))
                    .iter()
                    .map(|line| {
                        let noisy: Vec<usize> =
                            (0..LINE_CHARS).filter(|_| rng.below(20) == 0).collect();
                        misread(&mut rng, line, &noisy)
                    })
                    .collect();
                let paper = found(&block_of(&lines));
                assert_eq!(paper.message(), data, "{d} lines, round {round}");
            }
        }
    }

    /// With 10% of characters misread, a message often ends up a line or two
    /// short, and then there is none. What is read is the right message, with
    /// spare lines corroborating it, or (rarely) a wrong one with none.
    #[test]
    fn heavy_noise_is_not_read_as_something_else() {
        let mut rng = Rng::new(15);
        for (d, rounds) in [(16, 200), (50, 40)] {
            let (mut found, mut short) = (0, 0);
            for round in 0..rounds {
                let data = rng.bytes(d * LINE_BYTES);
                let lines: Vec<String> = lines_of(&encode(&data))
                    .iter()
                    .map(|line| {
                        let noisy: Vec<usize> =
                            (0..LINE_CHARS).filter(|_| rng.below(10) == 0).collect();
                        misread(&mut rng, line, &noisy)
                    })
                    .collect();
                let block = find(&block_of(&lines));
                let is_short = lines_read(&block) < d;
                match block {
                    Ok(paper) if paper.message() == data => {
                        assert!(!is_short && paper.spare > 0, "{d} lines, round {round}");
                        found += 1;
                    }
                    // Miscorrected lines with nothing to expose them.
                    Ok(paper) => assert!(!is_short && paper.spare == 0, "{d} lines, round {round}"),
                    Err(_) => {
                        assert!(is_short, "{d} lines, round {round}");
                        short += 1;
                    }
                }
            }
            assert!(
                found * 4 >= rounds * 3 && short * 20 >= rounds,
                "{d} lines: {found} of {rounds} read, {short} short"
            );
        }
    }

    #[test]
    fn any_input_can_be_read() {
        let mut rng = Rng::new(11);
        let junk: Vec<char> = "-- \n\n\r\tU?0OILl5SZ2*\u{2014}\u{FFFD}é".chars().collect();
        for round in 0..30 {
            let d = 1 + rng.below(if round % 50 == 0 { 238 } else { 20 });
            let block = encode(&rng.bytes(d * LINE_BYTES));
            let mut chars: Vec<char> = block.chars().collect();
            // The BEGIN line is left intact, or the block would rarely be
            // found.
            let start = block.find('\n').unwrap() + 1;
            for _ in 0..rng.below(d * 10) {
                let at = start + rng.below(chars.len() - start);
                match rng.below(5) {
                    0 => {
                        chars.remove(at);
                    }
                    1 => chars.insert(at, junk[rng.below(junk.len())]),
                    2 => chars[at] = junk[rng.below(junk.len())],
                    3 => chars[at] = crockford::character(rng.below(32) as u8),
                    _ => {
                        let end = (at + rng.below(30)).min(chars.len());
                        let copy = chars[at..end].to_vec();
                        chars.splice(at..at, copy);
                    }
                }
            }
            let text: String = chars.into_iter().collect();
            match find(&text) {
                Ok(paper) => {
                    let size = paper.readings.size;
                    assert_eq!(paper.message().len(), size.data * LINE_BYTES);
                    assert!(paper.lines_read() >= size.data);
                    paper.suspicion();
                }
                Err(unreadable) => {
                    // Enough lines read implies a message.
                    let size = unreadable.readings().map(|readings| readings.size);
                    assert!(size.is_none_or(|size| unreadable.lines_read() < size.data));
                    let report = unreadable.to_string();
                    assert!(report.lines().count() <= 1 + MAX_LISTED + 1, "{report}");
                }
            }
        }
    }

    #[test]
    fn nothing_is_made_of_nothing() {
        let mut rng = Rng::new(10);
        let report = unread(&block_of(&[])).to_string();
        assert!(report.contains("is empty"), "{report}");

        for lines in [1, 5, 19, 100] {
            let lines: Vec<String> = (0..lines)
                .map(|_| {
                    (0..LINE_CHARS)
                        .map(|_| crockford::character(rng.below(32) as u8))
                        .collect()
                })
                .collect();
            let report = unread(&block_of(&lines)).to_string();
            assert!(report.lines().count() <= 1 + MAX_LISTED + 1, "{report}");
            if lines.len() == 100 {
                assert!(report.contains("more)"), "{report}");
            }
        }
        // A line from a message of another size doesn't read.
        let mut mixed = lines_of(&encode(&sample(160)));
        let longer = lines_of(&encode(&sample(170)));
        mixed[4] = longer[4].clone();
        assert_eq!(found(&block_of(&mixed)).lines_read(), 18);
    }

    #[test]
    fn reports_say_what_to_look_at() {
        let data = sample(160);
        let lines = lines_of(&encode(&data));
        let mut changed = lines.clone();
        // Paper lines 2, 4, 9, 12 and 17. Line 4 is missing from the input,
        // which moves later lines up by one; the BEGIN line moves all of them
        // down by one.
        changed[1] = "????-????-GPZC-DKEM-JZY0-HYN?".into();
        changed[8] = "000-0000-00000-0000-A0AA-AAAA".into();
        changed[11] = "5AAA-AA7A-AAAA-AADA".into();
        changed[16] = "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA".into();
        changed.remove(3);
        let report = unread(&block_of(&changed)).to_string();
        let (summary, list) = report.split_once('\n').unwrap();
        assert!(
            summary.starts_with(
                "only 14 of the 19 lines of this PAPER PADDY MESSAGE could be read, and it takes 16"
            ),
            "{summary}"
        );
        assert_eq!(
            list.lines().map(str::trim).collect::<Vec<_>>(),
            [
                "paper line 2 (input line 3): could not be read; 9 unknown characters; \
                 easily misread: 0 (D or Q), D (0), G (6), Z (2)",
                "paper line 4: not in the input",
                "paper line 9 (input line 9): could not be read; group 1 has 3 characters \
                 instead of 4; group 3 has 5 characters instead of 4; easily misread: 0 (D or Q)",
                "paper line 12 (input line 12): could not be read; \
                 4 groups instead of 6; easily misread: 5 (S), 7 (1), D (0)",
                "paper line 17 (input line 17): could not be read",
            ]
        );
        changed[1].clone_from(&lines[1]);
        changed.insert(3, lines[3].clone());
        assert_eq!(read(&block_of(&changed)), data);
    }
}
