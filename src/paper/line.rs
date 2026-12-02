//! One line of a paper block: parsing its text and decoding it.
//!
//! Separators (dashes or whitespace) delimit a line's six groups, so an
//! inserted or dropped character misaligns only its own group. That leaves
//! few mappings of the text onto the expected characters ([`Alignment`]).
//! Each is decoded with the inner code ([`decode`]), which yields the line's
//! number as well as its data ([`Reading`]). A line that doesn't decode still
//! has a cost as any candidate line ([`Line::cost_as`]), which `solve` uses.

use super::rs::{self, Row};
use super::{
    DATA_CHARS, GROUP, GROUPS, LINE_BYTES, LINE_CHARS, Size, UNWRITTEN, crockford, unwritten,
};
use crate::ui::plural;
use std::collections::BTreeSet;

/// Maximum group-wise alignments of a line (see [`align`]); a line with more
/// gets none. 5³ allows three groups with an extra character each. With more,
/// a false decode is as likely as a true one.
const MAX_ALIGNMENTS: usize = 125;

/// Maximum characters a group may be over or under [`GROUP`] and still be
/// resized (see [`resize`]).
const MAX_MISALIGNED: usize = 2;

/// Easily confused pairs that Crockford's alphabet keeps distinct.
const LOOKALIKES: [(char, char); 7] = [
    ('5', 'S'),
    ('2', 'Z'),
    ('8', 'B'),
    ('6', 'G'),
    ('0', 'D'),
    ('0', 'Q'),
    ('1', '7'),
];

fn lookalikes(symbol: u8) -> impl Iterator<Item = u8> {
    LOOKALIKES.into_iter().filter_map(move |(a, b)| {
        let (a, b) = (crockford::value(a)?, crockford::value(b)?);
        match symbol {
            s if s == a => Some(b),
            s if s == b => Some(a),
            _ => None,
        }
    })
}

/// Whether `c` is a dash of any common kind: typists and their software
/// substitute them freely.
fn is_dash(c: char) -> bool {
    matches!(
        c,
        '-' | '\u{AD}' | '\u{2010}'
            ..='\u{2015}' | '\u{2043}' | '\u{2212}' | '\u{FE58}' | '\u{FE63}' | '\u{FF0D}'
    )
}

/// A character's value, or `None` (an erasure) if it has none.
type Symbol = Option<u8>;

/// One mapping of a line's text onto the [`LINE_CHARS`] expected characters.
#[derive(Debug)]
struct Alignment {
    symbols: [Symbol; LINE_CHARS],
    /// Surplus characters that this alignment drops.
    extra: usize,
}

impl Alignment {
    /// The cost of reading the line as `symbols`, in parts that sum to it:
    /// `extra`, then per expected character 2 if wrong and 1 if erased.
    fn costs(&self, symbols: &[u8; LINE_CHARS]) -> impl Iterator<Item = usize> {
        let each = (self.symbols.iter().zip(symbols)).map(|(found, expected)| match found {
            Some(symbol) if symbol == expected => 0,
            Some(_) => 2,
            None => 1,
        });
        std::iter::once(self.extra).chain(each)
    }
}

/// A non-empty input line.
#[derive(Debug)]
pub struct Line {
    /// 1-based input line number.
    pub input: usize,
    /// The text split at its separators (dashes or whitespace).
    groups: Vec<Vec<char>>,
    /// Empty if the groups can't be aligned (see [`align`]).
    alignments: Vec<Alignment>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reading {
    /// 0-based line number within the message.
    pub number: usize,
    /// Number of lines in the message.
    pub total: usize,
    pub row: Row,
    pub cost: usize,
}

impl Line {
    /// Returns `None` if `text` has only dashes and whitespace. Whitespace
    /// separates groups as dashes do: a hand-made copy often has it instead.
    pub fn new(input: usize, text: &str) -> Option<Line> {
        let groups: Vec<Vec<char>> = text
            .split(|c: char| is_dash(c) || c.is_whitespace())
            .filter(|group| !group.is_empty())
            .map(|group| group.chars().collect())
            .collect();
        let alignments = align(&groups);
        (!groups.is_empty()).then_some(Line {
            input,
            groups,
            alignments,
        })
    }

    fn chars(&self) -> impl Iterator<Item = char> {
        self.groups.iter().flatten().copied()
    }

    /// Reads the line as line `number`, or as whichever line it corrects to.
    /// `total` is the message's line count; if `None`, it is recovered too.
    ///
    /// Returns the cheapest reading over all alignments. `None` if there is
    /// none, or if two different readings tie for it.
    pub fn read(&self, number: usize, total: Option<usize>) -> Option<Reading> {
        let mut cheapest: Option<Reading> = None;
        let mut contradicted = false;
        for alignment in &self.alignments {
            let Some(mut found) = decode(&alignment.symbols, number, total) else {
                continue;
            };
            found.cost += alignment.extra;
            match &cheapest {
                Some(reading) if reading.cost < found.cost => {}
                Some(reading) if reading.cost == found.cost => {
                    contradicted |= (reading.total, reading.number, reading.row)
                        != (found.total, found.number, found.row);
                }
                _ => {
                    cheapest = Some(found);
                    contradicted = false;
                }
            }
        }
        cheapest.filter(|_| !contradicted)
    }

    /// The number of alignments: a measure of the work to examine the line.
    pub fn ways(&self) -> usize {
        self.alignments.len()
    }

    /// The cost of reading the line as `symbols` (2 per wrong character, 1
    /// per missing or extra one, as for a [`Reading`]) under its cheapest
    /// alignment. `None` if that exceeds `most` or nothing aligns.
    pub fn cost_as(&self, symbols: &[u8; LINE_CHARS], most: usize) -> Option<usize> {
        let costs = self.alignments.iter().filter_map(|alignment| {
            let mut cost = 0;
            for part in alignment.costs(symbols) {
                cost += part;
                if cost > most {
                    return None;
                }
            }
            Some(cost)
        });
        costs.min()
    }

    /// Error-message suffix listing what to check in the line; may be empty.
    pub fn problems(&self) -> String {
        let mut problems = Vec::new();
        let unknown = self
            .chars()
            .filter(|&c| crockford::value(c).is_none())
            .count();
        if unknown > 0 {
            let characters = plural(unknown, "character", "characters");
            problems.push(format!("{unknown} unknown {characters}"));
        }
        match self.groups.len() {
            GROUPS => {
                for (i, group) in self.groups.iter().enumerate() {
                    if group.len() != GROUP {
                        problems.push(format!(
                            "group {} has {} characters instead of {GROUP}",
                            i + 1,
                            group.len()
                        ));
                    }
                }
            }
            n => {
                let groups = plural(n, "group", "groups");
                problems.push(format!("{n} {groups} instead of {GROUPS}"));
            }
        }
        let symbols: BTreeSet<u8> = self.chars().filter_map(crockford::value).collect();
        let easily_misread: Vec<String> = symbols
            .into_iter()
            .filter_map(|symbol| {
                let others: Vec<String> = lookalikes(symbol)
                    .map(|other| crockford::character(other).to_string())
                    .collect();
                (!others.is_empty())
                    .then(|| format!("{} ({})", crockford::character(symbol), others.join(" or ")))
            })
            .collect();
        if !easily_misread.is_empty() {
            problems.push(format!("easily misread: {}", easily_misread.join(", ")));
        }
        problems
            .iter()
            .map(|problem| format!("; {problem}"))
            .collect()
    }
}

/// The candidate alignments of `groups`. Separators are trusted as group
/// boundaries, so a length error is confined to its group:
///
/// - Six groups: each is resized on its own ([`resize`]).
/// - Five: one was left out, at any of the six positions.
/// - Seven: any one of them is surplus (usually a group copied twice).
///
/// Text of exactly [`LINE_CHARS`] characters is also taken as is, whatever
/// its grouping, so a misplaced or missing separator costs nothing; five or
/// seven groups are then not tried. Other numbers of groups aren't aligned.
fn align(groups: &[Vec<char>]) -> Vec<Alignment> {
    let groups: Vec<Vec<Symbol>> = groups
        .iter()
        .map(|group| group.iter().map(|&c| crockford::value(c)).collect())
        .collect();
    let mut alignments = Vec::new();
    if let Ok(symbols) = groups.concat().try_into() {
        alignments.push(Alignment { symbols, extra: 0 });
    }
    let complete = !alignments.is_empty();

    // Each way to make six groups, with the number of characters it drops.
    let all: Vec<&[Symbol]> = groups.iter().map(Vec::as_slice).collect();
    let mut sixes: Vec<(Vec<&[Symbol]>, usize)> = Vec::new();
    match all.len() {
        // Six whole groups are the as-is alignment above.
        GROUPS if all.iter().any(|group| group.len() != GROUP) => sixes.push((all, 0)),
        n if n + 1 == GROUPS && !complete => {
            for at in 0..GROUPS {
                let mut six = all.clone();
                six.insert(at, &[]);
                sixes.push((six, 0));
            }
        }
        n if n == GROUPS + 1 && !complete => {
            for at in 0..n {
                let mut six = all.clone();
                let left_out = six.remove(at).len();
                sixes.push((six, left_out));
            }
        }
        _ => {}
    }
    // Per six: each group's resizings, and the total characters dropped.
    let sixes: Vec<(Vec<Vec<[Symbol; GROUP]>>, usize)> = sixes
        .into_iter()
        .map(|(six, left_out)| {
            let surplus = six.iter().map(|group| group.len().saturating_sub(GROUP));
            let extra = left_out + surplus.sum::<usize>();
            (six.into_iter().map(resize).collect(), extra)
        })
        .collect();
    let ways = sixes
        .iter()
        .map(|(six, _)| six.iter().map(Vec::len).product::<usize>());
    if ways.sum::<usize>() > MAX_ALIGNMENTS {
        return alignments;
    }
    for (six, extra) in sixes {
        let mut lines: Vec<Vec<Symbol>> = vec![Vec::new()];
        for options in &six {
            lines = lines
                .iter()
                .flat_map(|line| options.iter().map(|group| [&line[..], group].concat()))
                .collect();
        }
        alignments.extend(lines.into_iter().map(|line| Alignment {
            symbols: line.try_into().expect("six groups of four"),
            extra,
        }));
    }
    alignments
}

/// The distinct ways to make `group` four symbols: an erasure inserted or a
/// symbol removed at each position, once per character it is short or long.
/// Four erasures if it is off by more than [`MAX_MISALIGNED`], as a group
/// that was left out is.
fn resize(group: &[Symbol]) -> Vec<[Symbol; GROUP]> {
    if group.len().abs_diff(GROUP) > MAX_MISALIGNED {
        return vec![[None; GROUP]];
    }
    let mut ways = vec![group.to_vec()];
    while ways[0].len() != GROUP {
        let short = ways[0].len() < GROUP;
        ways = ways
            .iter()
            .flat_map(|way| {
                (0..way.len() + usize::from(short)).map(move |at| {
                    let mut way = way.clone();
                    if short {
                        way.insert(at, None);
                    } else {
                        way.remove(at);
                    }
                    way
                })
            })
            .collect();
        // Different positions can give the same result.
        ways.sort_unstable();
        ways.dedup();
    }
    ways.into_iter()
        .map(|way| way.try_into().expect("four symbols"))
        .collect()
}

/// [`Line::read`] for a single alignment.
fn decode(symbols: &[Symbol; LINE_CHARS], number: usize, total: Option<usize>) -> Option<Reading> {
    let mut received = received(symbols, unwritten(number, total.unwrap_or(0)));
    if total.is_none() {
        received[2] = None;
        received[3] = None;
    }
    let corrected = rs::correct(&received)?;

    // A given total isn't read from the paper, so it can't be wrong: a
    // correction that changes it is a miscorrection.
    let [number_high, number_low, total_high, total_low] = *corrected
        .word
        .first_chunk::<UNWRITTEN>()
        .expect("a word starts with the unwritten symbols");
    let number = usize::from(number_high) << 5 | usize::from(number_low);
    let found_total = usize::from(total_high) << 5 | usize::from(total_low);
    if total.is_some_and(|total| total != found_total)
        || Size::of_total(found_total).is_none()
        || number >= found_total
    {
        return None;
    }

    Some(Reading {
        number,
        total: found_total,
        row: row_of(&corrected.word),
        cost: 2 * corrected.errors + corrected.erasures,
    })
}

/// The received word for a line: the `expected` unwritten symbols, then the
/// written ones.
fn received(symbols: &[Symbol; LINE_CHARS], expected: [u8; UNWRITTEN]) -> [Option<u8>; rs::WORD] {
    let mut received = [None; rs::WORD];
    for (r, symbol) in received.iter_mut().zip(expected) {
        *r = Some(symbol);
    }
    received[UNWRITTEN..].copy_from_slice(symbols);
    received
}

fn row_of(word: &[u8; rs::WORD]) -> Row {
    let mut row = [0; LINE_BYTES];
    crockford::to_bytes(&word[UNWRITTEN..UNWRITTEN + DATA_CHARS], &mut row);
    row
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paper::tests::{lines_of, misread, replace};
    use crate::paper::{encode, written};
    use crate::testutil::Rng;

    #[test]
    fn groups_of_the_wrong_length_are_put_right() {
        let mut rng = Rng::new(5);
        let data = rng.bytes(160);
        let lines = lines_of(&encode(&data));
        let size = Size::of_data(16);
        let (mut read, mut tried) = (0, 0);
        for (number, line) in lines.iter().enumerate() {
            let line_is = |text: &str| {
                let line = Line::new(1, text).unwrap();
                line.read(number, Some(size.total))
                    .map(|reading| reading.row)
            };
            let expected = line_is(line);
            assert!(expected.is_some());
            let chars: Vec<char> = line.chars().collect();
            for at in 0..chars.len() {
                if chars[at] == '-' {
                    continue;
                }
                let mut short = chars.clone();
                short.remove(at);
                let mut long = chars.clone();
                long.insert(at, crockford::character(rng.below(32) as u8));
                for text in [short, long] {
                    let text: String = text.iter().collect();
                    tried += 1;
                    // Corrected or rejected, never misread.
                    match line_is(&text) {
                        None => {}
                        found => {
                            assert_eq!(found, expected, "{text}");
                            read += 1;
                        }
                    }
                    assert_eq!(line_is(&text.replace('-', " ")), line_is(&text));
                    // Without separators the length error could be anywhere,
                    // so nothing is tried.
                    let run_together = text.replace('-', "");
                    assert_eq!(Line::new(1, &run_together).unwrap().ways(), 0);
                }
            }
        }
        // A wrong alignment rarely decodes, and there are few of them.
        assert!(read > tried * 99 / 100, "{read} of {tried}");

        // One group short and a later one long: 24 characters, but shifted
        // in between.
        let line = &lines[5];
        let moved = format!("{}{}-Z{}", &line[..5], &line[6..14], &line[15..]);
        assert_eq!(
            Line::new(1, &moved)
                .unwrap()
                .groups
                .iter()
                .map(Vec::len)
                .collect::<Vec<_>>(),
            [4, 3, 4, 5, 4, 4]
        );
        // A dash misplaced, and a dash left out.
        let shifted = format!("{}-{}{}", &line[..3], &line[3..4], &line[5..]);
        let joined = format!("{}{}", &line[..4], &line[5..]);
        for text in [&moved, &shifted, &joined] {
            let found = Line::new(1, text).unwrap().read(5, Some(19));
            let row = found.unwrap().row;
            assert_eq!(row[..], data[50..60], "{text}");
        }
        for text in ["0000", &line[..10], &format!("{line}-{line}")] {
            let line = Line::new(1, text).unwrap();
            assert!(line.alignments.is_empty(), "{text}");
        }
    }

    #[test]
    fn lines_are_aligned_every_way_they_could_be() {
        let ways = |text: &str| {
            let line = Line::new(1, text).unwrap();
            line.alignments.len()
        };
        assert_eq!(ways("0123-4567-89AB-CDEF-GHJK-MNPQ"), 1);
        // A missing character could be any of the group's four, and an extra
        // one any of its five.
        assert_eq!(ways("0123-456-89AB-CDEF-GHJK-MNPQ"), 4);
        assert_eq!(ways("0123-45-89AB-CDEF-GHJK-MNPQ"), 6);
        assert_eq!(ways("0123-4567R-89AB-CDEF-GHJK-MNPQ"), 5);
        assert_eq!(ways("0123-4567RS-89AB-CDEF-GHJK-MNPQ"), 15);
        // Fewer where positions give the same result.
        assert_eq!(ways("0123-4444-89AB-CDEF-GHJK-MNPQ"), 1);
        assert_eq!(ways("0123-44444-89AB-CDEF-GHJK-MNPQ"), 1);
        assert_eq!(ways("0123-44445-89AB-CDEF-GHJK-MNPQ"), 2);
        assert_eq!(ways("0123-444-89AB-CDEF-GHJK-MNPQ"), 4);
        // Off by more than MAX_MISALIGNED: four erasures.
        assert_eq!(ways("0123-4-89AB-CDEF-GHJK-MNPQ"), 1);
        assert_eq!(ways("0123-4567RSTVW-89AB-CDEF-GHJK-MNPQ"), 1);
        // 24 characters are also taken as is.
        assert_eq!(ways("012-34567-89AB-CDEF-GHJK-MNPQ"), 1 + 4 * 5);
        // Up to MAX_ALIGNMENTS, and none past it.
        assert_eq!(ways("012-456-89A-CDEF-GHJK-MNPQ"), 4 * 4 * 4);
        assert_eq!(ways("0123R-4567S-89ABT-CDEF-GHJK-MNPQ"), MAX_ALIGNMENTS);
        assert_eq!(ways("012-456-89A-CDE-GHJK-MNPQ"), 0);
        // A missing group could be any of the six.
        assert_eq!(ways("0123-4567-89AB-CDEF-GHJK"), 6);
        assert_eq!(ways("0123-456-89AB-CDEF-GHJK"), 4 * 6);
        assert_eq!(ways("0123-456-89A-CDEF-GHJK"), 4 * 4 * 6);
        assert_eq!(ways("0123-456-89A-CDE-GHJK"), 0);
        assert_eq!(ways("0123-4567-89AB-CDEF"), 0);
        // And a surplus group any of the seven.
        assert_eq!(ways("0123-4567-89AB-CDEF-GHJK-MNPQ-RSTV"), 7);
        assert_eq!(ways("0123-4567-89AB-CDEF-GHJK-MNPQ-RST"), 1 + 6 * 4);
        assert_eq!(ways("0123-4567-89AB-CDEF-GHJK-MNPQ-RSTV-WXYZ"), 0);
        // 24 characters are taken as is, however they are separated.
        assert_eq!(ways("0123456789ABCDEFGHJKMNPQ"), 1);
        assert_eq!(ways("01234567-89AB-CDEF-GHJK-MNPQ"), 1);
        assert_eq!(ways("01-23-4567-89AB-CDEF-GHJK-MNPQ"), 1);
        assert_eq!(ways("0 1 2 3-4 5 6 7-8 9 A B-C D E F-G H J K-M N P Q"), 1);
        // Without separators, a missing or extra character or group could be
        // anywhere.
        assert_eq!(ways("0123456789ABCDEFGHJKMNP"), 0);
        assert_eq!(ways("0123456789ABCDEFGHJKMNPQR"), 0);
        assert_eq!(ways("0123456789ABCDEFGHJK"), 0);

        let groups = |text: &str| Line::new(1, text).unwrap().groups;
        let expected = groups("0123-4567-89AB-CDEF-GHJK-MNPQ");
        for text in [
            "0123 4567 89AB CDEF GHJK MNPQ",
            " 0123 - 4567 -89AB- CDEF\t-GHJK  MNPQ \r",
            "-0123--4567-89AB-CDEF-GHJK-MNPQ--",
            "0123\u{2013}4567\u{2014}89AB\u{2212}CDEF\u{AD}GHJK\u{2010}MNPQ",
        ] {
            assert_eq!(groups(text), expected, "{text}");
        }
        assert_eq!(ways("0123 456 89AB CDEF GHJK MNPQ"), 4);
        for text in ["", " \t", "-", " - -- "] {
            assert!(Line::new(1, text).is_none(), "{text:?}");
        }
    }

    /// A missing group amounts to four erasures at an unknown position.
    #[test]
    fn a_group_that_was_left_out_is_made_up_for() {
        let mut rng = Rng::new(6);
        let data = rng.bytes(160);
        let lines = lines_of(&encode(&data));
        let (mut read, mut tried) = (0, 0);
        for (number, line) in lines.iter().enumerate().take(16) {
            let groups: Vec<&str> = line.split('-').collect();
            for left_out in 0..GROUPS {
                let mut rest = groups.clone();
                rest.remove(left_out);
                for errors in [0, 2] {
                    let places = rng.choose(LINE_CHARS - GROUP, errors);
                    let text = misread(&mut rng, &rest.join("-"), &places);
                    let line = Line::new(1, &text).unwrap();
                    assert_eq!(line.ways(), GROUPS, "{text}");
                    tried += 1;
                    // Read correctly or not at all. With errors too, the group
                    // may also decode at another position: a tie.
                    let Some(reading) = line.read(number, Some(19)) else {
                        assert_eq!(errors, 2, "{text}");
                        continue;
                    };
                    assert_eq!(reading.row[..], data[number * 10..][..10], "{text}");
                    assert!((GROUP..=rs::PARITY).contains(&reading.cost), "{text}");
                    read += 1;
                }
            }
        }
        // All of those with no other errors, and some of the rest.
        assert!(read > tried / 2, "{read} of {tried}");
    }

    /// Dropping a surplus group leaves no erasures, so the full correction
    /// capacity remains for errors.
    #[test]
    fn a_group_that_was_copied_twice_is_left_out() {
        let mut rng = Rng::new(16);
        let data = rng.bytes(160);
        let lines = lines_of(&encode(&data));
        let (mut read, mut tried) = (0, 0);
        for (number, line) in lines.iter().enumerate().take(16) {
            let groups: Vec<&str> = line.split('-').collect();
            for twice in 0..GROUPS {
                let mut copy = groups.clone();
                copy.insert(twice, groups[twice]);
                // Wrong characters may be in either copy of the group.
                for errors in [0, 2, 4] {
                    let places = rng.choose(LINE_CHARS + GROUP, errors);
                    let text = misread(&mut rng, &copy.join("-"), &places);
                    let line = Line::new(1, &text).unwrap();
                    assert_eq!(line.ways(), GROUPS + 1, "{text}");
                    tried += 1;
                    // Read correctly or not at all. With four errors, the line
                    // without another of its groups may decode too: a tie.
                    let Some(reading) = line.read(number, Some(19)) else {
                        assert_eq!(errors, 4, "{text}");
                        continue;
                    };
                    assert_eq!(reading.row[..], data[number * 10..][..10], "{text}");
                    assert!(
                        (GROUP..=GROUP + 2 * errors).contains(&reading.cost),
                        "{text}"
                    );
                    read += 1;
                }
            }
        }
        assert!(read > tried * 19 / 20, "{read} of {tried}");
    }

    /// A line with one error too many is still near the true line.
    #[test]
    fn unread_lines_are_close_to_what_they_should_be() {
        let mut rng = Rng::new(7);
        let data = rng.bytes(160);
        let size = Size::of_data(16);
        let block = encode(&data);
        for (number, text) in lines_of(&block).iter().enumerate().take(16) {
            let row: Row = data[number * 10..][..10].try_into().unwrap();
            let symbols = written(number, size, &row);
            let clean = Line::new(1, text).unwrap();
            assert_eq!(clean.cost_as(&symbols, 0), Some(0));

            // Each costs 10: just past what the code corrects.
            for (wrong, unknown) in [(5, 0), (4, 2), (3, 4)] {
                let places = rng.choose(LINE_CHARS, wrong + unknown);
                let damaged = misread(&mut rng, text, &places[..wrong]);
                let damaged = replace(&damaged, &places[wrong..], |_| '?');
                let line = Line::new(1, &damaged).unwrap();
                let cost = 2 * wrong + unknown;
                assert_eq!(line.cost_as(&symbols, cost), Some(cost), "{damaged}");
                assert_eq!(line.cost_as(&symbols, cost - 1), None, "{damaged}");
            }
            let junk: String = (0..LINE_CHARS)
                .map(|_| crockford::character(rng.below(32) as u8))
                .collect();
            let junk = Line::new(1, &junk).unwrap();
            assert_eq!(junk.cost_as(&symbols, 2 * rs::PARITY), None);
            let nothing = Line::new(1, "(page 2)").unwrap();
            assert_eq!(nothing.ways(), 0);
            assert_eq!(nothing.cost_as(&symbols, usize::MAX), None);
        }
    }

    #[test]
    fn lookalikes_go_both_ways() {
        let names = |c| {
            lookalikes(crockford::value(c).unwrap())
                .map(crockford::character)
                .collect::<String>()
        };
        for (c, expected) in [
            ('5', "S"),
            ('S', "5"),
            ('2', "Z"),
            ('Z', "2"),
            ('8', "B"),
            ('B', "8"),
            ('6', "G"),
            ('G', "6"),
            ('0', "DQ"),
            ('D', "0"),
            ('Q', "0"),
            ('1', "7"),
            ('7', "1"),
            ('A', ""),
            ('W', ""),
        ] {
            assert_eq!(names(c), expected, "{c}");
        }
    }
}
