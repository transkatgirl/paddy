//! Combining the lines of a paper block ([`Readings`]): the message's line
//! count ([`Readings::find`]), the reliability order of its lines
//! ([`Readings::rank`]), and its most likely contents ([`Readings::solve`]).

use super::line::{Line, Reading};
use super::rs::{self, Row};
use super::{LINE_CHARS, MAX_DATA_LINES, MAX_LINES, Size, written};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

/// Maximum line subsets tried, in order of cost.
const MAX_CHOICES: usize = 2048;

/// Minimum total unused correction capacity (see [`Readings::left`]) for
/// readings' agreement on a size to be more than chance.
const ENOUGH_LEFT: usize = 2 * rs::PARITY;

/// Maximum [`Line::cost_as`] for a block line to count as close to a message
/// line: 8 wrong characters of 24, twice what the inner code corrects. (An
/// unrelated line has about 23 wrong.)
const CLOSE: usize = 2 * rs::PARITY;

/// Maximum alignments (see [`Line::ways`]) examined per candidate in
/// [`Block::close_to`].
const MAX_WAYS: usize = 256;

/// Maximum cost at which a reading identifies its line, whatever number the
/// line was tried at.
///
/// Two lines differ in more than [`rs::PARITY`] symbols, written or not, so
/// the costs of reading one text as each of them sum to at least
/// 2 × ([`rs::PARITY`] + 1). A readable line tried at the wrong number costs,
/// as itself, at most [`rs::PARITY`] for its damage plus 2 for each of the
/// two number symbols. That leaves at least [`rs::PARITY`] - 2 for a reading
/// as any other line, so a cheaper reading is of the line itself.
///
/// A costlier reading may be of another line: one with 8 erasures reads as
/// whatever number it is tried at. So only settled readings anchor the
/// numbering of other lines (see [`Readings::read`]).
const SETTLED: usize = rs::PARITY - 3;

fn settled(reading: &Reading) -> bool {
    reading.cost <= SETTLED
}

/// Maximum count of numbers that a line's settled neighbours allow it (see
/// [`Readings::between`]) for all of them to be tried. With more, only the
/// least and the greatest are.
const MAX_BETWEEN: usize = 8;

/// Maximum rounds in [`Readings::read`]. Lines copied in order are read
/// after two or three.
const MAX_ROUNDS: usize = 16;

/// The readings of a block's lines, under one assumed message size.
#[derive(Debug)]
pub struct Readings {
    pub size: Size,
    /// Per block line: its reading, if it could be read.
    pub each: Vec<Option<Reading>>,
    /// Per block line: its other readings that cost the same as the one in
    /// `each` (see [`Readings::take`]). Usually empty.
    pub others: Vec<Vec<Reading>>,
}

/// Bounds on a block line's number from the nearest anchor reading on either
/// side (see [`Readings::around`]), assuming the block lines in between are
/// distinct message lines in order: the line is at least as far past the
/// anchor before it as it is in the block, and as far short of the one after.
#[derive(Clone, Copy, Default)]
struct Around {
    /// `None` if no anchor is before the line.
    least: Option<isize>,
    /// `None` if no anchor is after it. Less than `least` if the anchors have
    /// fewer numbers between them than there are block lines.
    most: Option<isize>,
}

impl Around {
    fn fits(&self, number: usize) -> bool {
        let number = number as isize;
        self.least.is_none_or(|least| least <= number)
            && self.most.is_none_or(|most| number <= most)
    }
}

/// Per-line state of [`Readings::read`].
#[derive(Default)]
struct Trials {
    /// The numbers that the line has been tried at.
    tried: Vec<usize>,
    /// The distinct readings found, in order of discovery.
    found: Vec<Reading>,
}

impl Readings {
    /// Determines the message size and reads `lines` under it. `None` if too
    /// few lines can be read under any size to tell which it is.
    pub fn find(lines: &[Line]) -> Option<Readings> {
        // Vote on the totals the lines decode to; ties go to the lower cost.
        let mut votes: BTreeMap<usize, (usize, usize)> = BTreeMap::new();
        for (i, line) in lines.iter().enumerate() {
            if let Some(reading) = line.read(i.min(MAX_LINES - 1), None) {
                let (count, cost) = votes.entry(reading.total).or_default();
                *count += 1;
                *cost += reading.cost;
            }
        }
        let voted = votes
            .iter()
            .max_by_key(|&(_, &(count, cost))| (count, Reverse(cost)))
            .and_then(|(&total, _)| Size::of_total(total))
            .map(|size| Readings::read(size, lines));
        if let Some(readings) = &voted
            && readings.lines_read() >= readings.size.data
            && readings.left() >= ENOUGH_LEFT
        {
            return voted;
        }

        // Recovering the total costs a line two erasures, so a line can be too
        // damaged to vote yet readable once the total is known. The total is
        // near the number of lines present, so try the sizes around it and
        // take the one under which the most lines read best.
        let spare = MAX_LINES - MAX_DATA_LINES;
        let likely = lines.len().saturating_sub(spare)..=lines.len() + spare;
        let score = |readings: &Readings| {
            let read = readings.lines_read();
            let sufficient = read >= readings.size.data;
            let unlikely = readings.size.total.abs_diff(lines.len());
            (sufficient, read + readings.left(), Reverse(unlikely))
        };
        // Accept such a size only if at least half of the lines (and at least
        // 3) read under it, which doesn't happen by chance. They may still be
        // too few for a message: the error report then goes by them.
        let best = likely
            .filter_map(Size::of_total)
            .map(|size| Readings::read(size, lines))
            .max_by_key(score)
            .filter(|readings| {
                let read = readings.lines_read();
                read >= 3 && 2 * read >= lines.len()
            });
        match (voted, best) {
            (Some(voted), Some(best)) if score(&voted) >= score(&best) => Some(voted),
            (voted, best) => best.or(voted),
        }
    }

    /// Reads `lines` as lines of a message of `size`.
    ///
    /// A line's parity covers its number, so a line is decoded at an assumed
    /// number. The first is its position in the block: a misplaced line
    /// still reads there if it has the capacity left to correct its number.
    /// Then, in rounds (each new reading can help its neighbours), it is
    /// tried at:
    ///
    /// - The numbers that the nearest reading on either side implies
    ///   ([`Readings::implied_numbers`]). A correct number needs no
    ///   correction, which leaves more capacity for the characters.
    /// - If it has no settled reading (see [`SETTLED`]), every number that
    ///   the settled readings around it allow ([`Readings::between`]): lines
    ///   may have been skipped on either side of it.
    ///
    /// The line's reading is the cheapest found (see [`Readings::take`]).
    ///
    /// The work is bounded for any input: at most [`MAX_ROUNDS`] rounds, at
    /// most 2 + [`MAX_BETWEEN`] numbers per line in a round, and no number
    /// twice for a line.
    fn read(size: Size, lines: &[Line]) -> Readings {
        let mut readings = Readings {
            size,
            each: vec![None; lines.len()],
            others: vec![Vec::new(); lines.len()],
        };
        let mut trials: Vec<Trials> = lines.iter().map(|_| Trials::default()).collect();
        let mut numbers: Vec<Vec<usize>> = (0..lines.len())
            .map(|i| vec![i.min(size.total - 1)])
            .collect();
        // No bounds yet: nothing is read.
        let mut around = readings.around(settled);
        for _ in 0..MAX_ROUNDS {
            let mut changed = false;
            for (i, line) in lines.iter().enumerate() {
                let Trials { tried, found } = &mut trials[i];
                for &number in &numbers[i] {
                    if tried.contains(&number) {
                        continue;
                    }
                    tried.push(number);
                    let Some(reading) = line.read(number, Some(size.total)) else {
                        continue;
                    };
                    // Different numbers can yield the same reading.
                    let is_same =
                        |r: &&mut Reading| (r.number, r.row) == (reading.number, reading.row);
                    match found.iter_mut().find(is_same) {
                        Some(same) => same.cost = same.cost.min(reading.cost),
                        None => found.push(reading),
                    }
                }
                changed |= readings.take(i, found, around[i]);
            }
            if !changed {
                break;
            }
            // The next round's numbers and its `take` both go by the settled
            // readings as they are now.
            around = readings.around(settled);
            numbers = readings.implied_numbers();
            for (numbers, between) in numbers.iter_mut().zip(readings.between(&around)) {
                for number in between {
                    if !numbers.contains(&number) {
                        numbers.push(number);
                    }
                }
            }
        }
        readings
    }

    /// Sets the reading of block line `i` to the cheapest of `found` (all of
    /// its readings so far). Returns whether that changed it.
    ///
    /// A line that used the code's full capacity can cost the same at several
    /// numbers, as a different line at each. Of such a tie, the first that
    /// fits `around` (the line's bounds from the settled readings) is taken,
    /// or the first of all if none does. The rest go to [`Readings::others`],
    /// for [`Readings::solve`] to decide between.
    fn take(&mut self, i: usize, found: &[Reading], around: Around) -> bool {
        let Some(least) = found.iter().map(|reading| reading.cost).min() else {
            return false;
        };
        let mut cheapest: Vec<&Reading> = found.iter().filter(|r| r.cost == least).collect();
        let in_order = cheapest.iter().position(|r| around.fits(r.number));
        let reading = cheapest.remove(in_order.unwrap_or(0)).clone();
        self.others[i] = cheapest.into_iter().cloned().collect();
        let changed = self.each[i].as_ref() != Some(&reading);
        self.each[i] = Some(reading);
        changed
    }

    /// The [`Around`] of each block line, with the readings that satisfy
    /// `anchor` as anchors.
    fn around(&self, anchor: impl Fn(&Reading) -> bool) -> Vec<Around> {
        let anchored = |(i, reading): (usize, &Option<Reading>)| {
            let reading = reading.as_ref().filter(|reading| anchor(reading))?;
            Some((i as isize, reading.number as isize))
        };
        let mut around = vec![Around::default(); self.each.len()];
        let mut before = None;
        for (i, reading) in self.each.iter().enumerate() {
            around[i].least = before.map(|(j, number)| number + (i as isize - j));
            before = anchored((i, reading)).or(before);
        }
        let mut after = None;
        for (i, reading) in self.each.iter().enumerate().rev() {
            around[i].most = after.map(|(j, number)| number - (j - i as isize));
            after = anchored((i, reading)).or(after);
        }
        around
    }

    /// Those of `numbers` that are line numbers of the message.
    fn in_message(&self, numbers: impl IntoIterator<Item = isize>) -> Vec<usize> {
        let total = self.size.total as isize;
        let in_message = (numbers.into_iter()).filter(|number| (0..total).contains(number));
        in_message.map(|number| number as usize).collect()
    }

    /// For each block line, the numbers implied by its distance from the
    /// nearest reading before it and from the nearest one after it, settled
    /// or not: the two bounds of its [`Around`].
    pub fn implied_numbers(&self) -> Vec<Vec<usize>> {
        let numbers = |around: Around| {
            let mut numbers = self.in_message([around.least, around.most].into_iter().flatten());
            numbers.dedup();
            numbers
        };
        self.around(|_| true).into_iter().map(numbers).collect()
    }

    /// For each block line without a settled reading, every number within
    /// `around` (its bounds from the settled readings). Only the two bounds
    /// if they span more than [`MAX_BETWEEN`] numbers or are inverted (as
    /// with a foreign line between the anchors). Empty for a line with a
    /// settled reading.
    ///
    /// A missing bound defaults to the line's distance from the start or end
    /// of the block: a line is no earlier in a message than it is in the
    /// block, and no nearer its end.
    fn between(&self, around: &[Around]) -> Vec<Vec<usize>> {
        let (lines, total) = (self.each.len() as isize, self.size.total as isize);
        let numbers = |(i, around): (usize, &Around)| -> Vec<usize> {
            if self.each[i].as_ref().is_some_and(settled) {
                return Vec::new();
            }
            let i = i as isize;
            let least = around.least.unwrap_or(i);
            let most = around.most.unwrap_or(total - (lines - i));
            if least <= most && most - least < MAX_BETWEEN as isize {
                self.in_message(least..=most)
            } else {
                self.in_message([least, most])
            }
        };
        around.iter().enumerate().map(numbers).collect()
    }

    /// Total unused correction capacity of the readings. Under a wrong size,
    /// lines only read by chance, with hardly any capacity to spare.
    fn left(&self) -> usize {
        let costs = self.each.iter().flatten().map(|reading| reading.cost);
        costs.map(|cost| rs::PARITY.saturating_sub(cost)).sum()
    }

    pub fn numbers_read(&self) -> BTreeSet<usize> {
        self.each.iter().flatten().map(|r| r.number).collect()
    }

    /// The number of distinct message lines read.
    pub fn lines_read(&self) -> usize {
        self.numbers_read().len()
    }

    /// The distinct readings in [`Readings::each`] and [`Readings::others`],
    /// most reliable (cheapest) first.
    ///
    /// Of several readings of the same message line, at most one is right, so
    /// all but the cheapest get a cost that ranks them below every
    /// uncontradicted reading. A reading that is only in `others` ranks after
    /// the rest of its cost: it is the less likely, but [`Readings::solve`]
    /// builds candidates from either.
    pub fn rank(&self) -> Vec<Reading> {
        // Each with whether it is from `others`.
        let readings = (self.each.iter().flatten().map(|reading| (reading, false)))
            .chain(self.others.iter().flatten().map(|reading| (reading, true)));
        // A penalty that exceeds every reading's cost.
        let costs = readings.clone().map(|(reading, _)| reading.cost);
        let contradicted = costs.max().map_or(0, |most| most + 1);
        let mut by_number: BTreeMap<usize, Vec<(Reading, bool)>> = BTreeMap::new();
        for (reading, other) in readings {
            let same = by_number.entry(reading.number).or_default();
            match same.iter_mut().find(|(r, _)| r.row == reading.row) {
                Some((r, only_other)) => {
                    r.cost = r.cost.min(reading.cost);
                    *only_other &= other;
                }
                None => same.push((reading.clone(), other)),
            }
        }
        let order = |(reading, other): &(Reading, bool)| (reading.cost, *other);
        let mut ranked = Vec::new();
        for mut same in by_number.into_values() {
            same.sort_by_key(order);
            for (reading, _) in &mut same[1..] {
                reading.cost += contradicted;
            }
            ranked.extend(same);
        }
        ranked.sort_by_key(order);
        ranked.into_iter().map(|(reading, _)| reading).collect()
    }
}

struct Block<'a> {
    lines: &'a [Line],
    readings: &'a Readings,
}

pub struct Candidate {
    pub message: Vec<u8>,
    /// Which of the ranked readings it agrees with.
    agrees: Vec<bool>,
    /// The number of its other lines that some block line is close to (see
    /// [`Block::close_to`]).
    close: usize,
}

impl Candidate {
    /// The candidate determined by the readings `chosen` (indices into
    /// `ranked`): *D* of them, of different message lines.
    fn solve(block: &Block, ranked: &[Reading], chosen: &[usize]) -> Candidate {
        let size = block.readings.size;
        let known: Vec<(u8, Row)> = chosen
            .iter()
            .map(|&i| (ranked[i].number as u8, ranked[i].row))
            .collect();
        let rows = rs::interpolate(&known, 0..size.total as u8);
        let agrees: Vec<bool> = ranked
            .iter()
            .map(|reading| rows[reading.number] == reading.row)
            .collect();
        let mut agreed = vec![false; size.total];
        for (reading, _) in ranked.iter().zip(&agrees).filter(|&(_, &agrees)| agrees) {
            agreed[reading.number] = true;
        }
        Candidate {
            message: rows[..size.data].concat(),
            agrees,
            close: block.close_to(&rows, &agreed),
        }
    }

    fn agreeing(&self) -> usize {
        self.agrees.iter().filter(|&&agrees| agrees).count()
    }

    /// The number of the message's lines that the block corroborates, by an
    /// agreeing reading or a close line.
    fn borne_out(&self) -> usize {
        self.agreeing() + self.close
    }

    /// Corroborating lines beyond those needed to determine the message.
    pub fn spare(&self, size: Size) -> usize {
        self.borne_out().saturating_sub(size.data)
    }

    /// Whether no other message could be corroborated as much. `unread` is
    /// the number of alignable lines that weren't read.
    ///
    /// Two different messages share fewer than *D* lines, so together they
    /// agree with fewer than all the readings plus *D*. An unread line is
    /// hardly ever close to lines of both, so the same bound holds for
    /// corroboration over read and unread lines.
    fn is_unbeatable(&self, size: Size, unread: usize) -> bool {
        let read = self.agrees.len();
        2 * self.agreeing() >= read + size.data || 2 * self.borne_out() >= read + unread + size.data
    }
}

impl Readings {
    /// The most likely message of a block, given `lines` and these readings
    /// of them. `None` if too few lines were read to make one.
    ///
    /// Each candidate ([`Block::candidates`]) is built from *D* readings and
    /// checked against the rest. A reading corroborates it by agreeing with
    /// it, and an unread line by being close to one of its lines
    /// ([`Block::close_to`]). Neither happens by chance, so the most
    /// corroborated candidate wins, the earliest on a tie.
    ///
    /// Unread lines only corroborate: no candidate is built from a guess at
    /// one.
    pub fn solve(&self, lines: &[Line]) -> Option<Candidate> {
        let block = Block {
            lines,
            readings: self,
        };
        block.likeliest(&self.rank())
    }
}

impl Block<'_> {
    /// The number of a message's lines with no agreeing reading that some
    /// block line is close to ([`CLOSE`]). `rows` is all of the message's
    /// lines, and `agreed` marks those a reading agrees with.
    ///
    /// An unread or miscorrected line is usually still mostly right, so it is
    /// close to the line it should have been and to no other line of any
    /// message.
    fn close_to(&self, rows: &[Row], agreed: &[bool]) -> usize {
        // Built lazily: often no line needs them.
        let mut others: Option<Vec<(usize, [u8; LINE_CHARS])>> = None;
        let mut close = BTreeSet::new();
        let mut ways = 0;
        let Readings {
            size,
            each,
            others: could_be,
        } = self.readings;
        for ((line, reading), could_be) in self.lines.iter().zip(each).zip(could_be) {
            // Skip a line that agrees, by its reading or one of its `others`.
            let agrees = |reading: &Reading| rows[reading.number] == reading.row;
            if line.ways() == 0 || reading.iter().chain(could_be).any(agrees) {
                continue;
            }
            ways += line.ways();
            if ways > MAX_WAYS {
                break;
            }
            let others = others.get_or_insert_with(|| {
                let numbers = (0..rows.len()).filter(|&number| !agreed[number]);
                numbers
                    .map(|number| {
                        let symbols = written(number, *size, &rows[number]);
                        (number, symbols)
                    })
                    .collect()
            });
            let costs = others
                .iter()
                .filter_map(|(number, symbols)| Some((line.cost_as(symbols, CLOSE)?, *number)));
            // A block line is one line of the message at most: the closest.
            if let Some((_, number)) = costs.min() {
                close.insert(number);
            }
        }
        close.len()
    }

    /// The most corroborated of the candidates built from `ranked`, the first
    /// on a tie. `None` if there are none.
    fn likeliest(&self, ranked: &[Reading]) -> Option<Candidate> {
        // `min_by_key` returns the first of equal elements, where `max_by_key`
        // would return the last.
        self.candidates(ranked)
            .into_iter()
            .min_by_key(|candidate| Reverse(candidate.borne_out()))
    }

    /// The distinct candidates built from *D* of `ranked`, up to the first
    /// that is unbeatable ([`Candidate::is_unbeatable`]).
    ///
    /// Except for short messages, there are too many subsets to try them all,
    /// so they come in three stages:
    ///
    /// 1. The *D* most reliable readings.
    /// 2. Subsets without the wrong lines that the spare lines identify,
    ///    which catches wrong lines that read cleanly
    ///    ([`without_wrong_lines`]).
    /// 3. All other subsets in order of total cost ([`Choices`]), so that the
    ///    least reliable readings are dropped first: [`MAX_CHOICES`] at most,
    ///    counting stage 1. For a short message this is exhaustive, and
    ///    covers a wrong line with only one spare line: closeness then tells
    ///    the candidates apart.
    ///
    /// No candidate is built from two readings of one message line, nor from
    /// two of one block line (its reading and its [`Readings::others`]): a
    /// block line is one message line at most.
    fn candidates(&self, ranked: &[Reading]) -> Vec<Candidate> {
        let size = self.readings.size;
        if ranked.len() < size.data {
            return Vec::new();
        }
        let one_of_several = self.one_of_several(ranked);
        let unread = (self.lines.iter().zip(&self.readings.each))
            .filter(|(line, reading)| reading.is_none() && line.ways() > 0)
            .count();
        let mut by_cost = Choices::new(ranked, size.data).take(MAX_CHOICES);
        let choices = (by_cost.next().into_iter())
            .chain(without_wrong_lines(size, ranked))
            .chain(by_cost);

        let mut candidates: Vec<Candidate> = Vec::new();
        for chosen in choices {
            let mut numbers = BTreeSet::new();
            if !chosen.iter().all(|&i| numbers.insert(ranked[i].number)) {
                continue;
            }
            let mut lines = BTreeSet::new();
            let mut several = chosen.iter().filter_map(|&i| one_of_several[i]);
            if !several.all(|line| lines.insert(line)) {
                continue;
            }
            // Already a candidate: an earlier one agrees with all of these.
            if candidates
                .iter()
                .any(|candidate| chosen.iter().all(|&i| candidate.agrees[i]))
            {
                continue;
            }
            let candidate = Candidate::solve(self, ranked, &chosen);
            let unbeatable = candidate.is_unbeatable(size, unread);
            candidates.push(candidate);
            if unbeatable {
                break;
            }
        }
        candidates
    }

    /// For each of `ranked`, the block line that it is one of several
    /// readings of (see [`Readings::others`]). `None` for a line's only
    /// reading.
    fn one_of_several(&self, ranked: &[Reading]) -> Vec<Option<usize>> {
        let Readings { each, others, .. } = self.readings;
        let mut line_of = vec![None; ranked.len()];
        for (line, (reading, others)) in each.iter().zip(others).enumerate() {
            if others.is_empty() {
                continue;
            }
            for one in reading.iter().chain(others) {
                let same = |r: &Reading| (r.number, r.row) == (one.number, one.row);
                if let Some(at) = ranked.iter().position(same) {
                    line_of[at].get_or_insert(line);
                }
            }
        }
        line_of
    }
}

/// Subsets of *D* of `ranked` (as indices) that exclude wrong lines, whatever
/// those cost.
///
/// Wrong lines can be located given two spare lines for each
/// ([`rs::wrong_rows`]). Unreliable lines would use those up, so the search
/// runs on the *D* + 2 most reliable lines, then *D* + 4, and so on.
fn without_wrong_lines(size: Size, ranked: &[Reading]) -> impl Iterator<Item = Vec<usize>> {
    // The most reliable reading of each line.
    let mut numbers = BTreeSet::new();
    let lines: Vec<usize> = (0..ranked.len())
        .filter(|&i| numbers.insert(ranked[i].number))
        .collect();
    (size.data + 2..=lines.len())
        .step_by(2)
        .filter_map(move |believed| {
            let lines = &lines[..believed];
            let rows: Vec<(u8, Row)> = lines
                .iter()
                .map(|&i| (ranked[i].number as u8, ranked[i].row))
                .collect();
            let wrong = rs::wrong_rows(&rows, size.data)?;
            let right = (0..believed).filter(|place| !wrong.contains(place));
            Some(right.take(size.data).map(|place| lines[place]).collect())
        })
}

/// Every subset of `ranked` of the required size (as indices), exactly once,
/// in order of total cost.
struct Choices<'a> {
    ranked: &'a [Reading],
    /// The frontier. From the cheapest subset, successors are generated by
    /// advancing its last element, then the one before it, and so on.
    queue: BinaryHeap<Reverse<Queued>>,
    queued: usize,
}

/// A queued subset, ordered by cost and then by insertion.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Queued {
    cost: usize,
    /// Insertion sequence number.
    order: usize,
    chosen: Vec<usize>,
    /// The index within `chosen` of the element being advanced.
    moving: usize,
}

impl Choices<'_> {
    /// `needed` is the subset size, at most `ranked.len()`.
    fn new(ranked: &[Reading], needed: usize) -> Choices<'_> {
        let cheapest = Queued {
            cost: ranked[..needed].iter().map(|r| r.cost).sum(),
            order: 0,
            chosen: (0..needed).collect(),
            moving: needed - 1,
        };
        Choices {
            ranked,
            queue: BinaryHeap::from([Reverse(cheapest)]),
            queued: 1,
        }
    }
}

impl Iterator for Choices<'_> {
    type Item = Vec<usize>;

    fn next(&mut self) -> Option<Vec<usize>> {
        let Reverse(Queued {
            cost,
            chosen,
            moving,
            ..
        }) = self.queue.pop()?;
        let ranked = self.ranked;
        let limit = chosen.get(moving + 1).copied().unwrap_or(ranked.len());
        let mut move_up = |i: usize| {
            let mut next = chosen.clone();
            next[i] += 1;
            self.queue.push(Reverse(Queued {
                cost: cost - ranked[chosen[i]].cost + ranked[next[i]].cost,
                order: self.queued,
                chosen: next,
                moving: i,
            }));
            self.queued += 1;
        };
        if chosen[moving] + 1 < limit {
            move_up(moving);
        }
        if chosen[moving] > moving && moving > 0 {
            move_up(moving - 1);
        }
        Some(chosen)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paper::tests::{block_of, found, lines_of, misread_some};
    use crate::paper::{LINE_BYTES, encode};
    use crate::testutil::Rng;

    #[test]
    fn contradicted_lines_rank_below_the_others() {
        let reading = |number, first, cost| {
            let mut row = [0; LINE_BYTES];
            row[0] = first;
            Some(Reading {
                number,
                total: 19,
                row,
                cost,
            })
        };
        let each = vec![
            reading(4, 1, 6),
            reading(2, 2, 0),
            None,
            // The same reading twice, and a conflicting one.
            reading(0, 3, 5),
            reading(0, 3, 1),
            reading(0, 4, 2),
            reading(1, 5, 8),
            // Extra characters can push a reading's cost above PARITY.
            reading(3, 6, 12),
        ];
        let others = vec![Vec::new(); each.len()];
        let readings = Readings {
            size: Size::of_data(16),
            each,
            others,
        };
        let ranked: Vec<(usize, u8)> = readings
            .rank()
            .iter()
            .map(|reading| (reading.number, reading.row[0]))
            .collect();
        assert_eq!(ranked, [(2, 2), (0, 3), (4, 1), (1, 5), (3, 6), (0, 4)]);
        assert_eq!(readings.lines_read(), 5);

        // So the first D readings are never two of the same line. Here: a line
        // of another message, and no spare line.
        let mut rng = Rng::new(12);
        let (data, other) = (rng.bytes(160), rng.bytes(160));
        let lines = lines_of(&encode(&data));
        let others = lines_of(&encode(&other));
        let mut changed: Vec<String> = lines[..16]
            .iter()
            .map(|line| misread_some(&mut rng, line, 1))
            .collect();
        changed[3].clone_from(&lines[3]);
        changed.insert(4, misread_some(&mut rng, &others[3], 1));
        let paper = found(&block_of(&changed));
        assert_eq!(paper.message(), data);
    }

    /// [`Readings::read`] stops after [`MAX_ROUNDS`] even if every round
    /// yields a new reading. Here each copy of a line reads only once the
    /// copy after it has, at the number which that implies: one per round.
    #[test]
    fn lines_that_read_one_after_another_are_not_tried_for_ever() {
        let mut rng = Rng::new(19);
        let size = Size::of_data(MAX_DATA_LINES);
        let data = rng.bytes(MAX_DATA_LINES * LINE_BYTES);
        let lines = lines_of(&encode(&data));
        let read_as = |text: &str, number: usize| {
            let line = Line::new(1, text).unwrap();
            line.read(number, Some(size.total))
        };
        // Line 1 with 3 errors reads at number 0 or 1, but not at the last
        // number, where its place in the block has each copy tried first.
        let copies = std::iter::repeat_with(|| misread_some(&mut rng, &lines[1], 3))
            .filter(|copy| read_as(copy, size.total - 1).is_none())
            .take(300);
        let mut block: Vec<String> = vec!["x".to_string(); size.total - 1];
        block.extend(copies);
        assert!(read_as(&block[400], 0).is_some_and(|reading| reading.number == 1));
        // A clean copy, which reads at any number.
        block.push(lines[1].clone());

        let block: Vec<Line> = (block.iter().enumerate())
            .map(|(i, text)| Line::new(i + 1, text).unwrap())
            .collect();
        let readings = Readings::read(size, &block);
        let read: Vec<usize> = (0..block.len())
            .filter(|&i| readings.each[i].is_some())
            .collect();
        // The clean copy in the first round, then the copy before the last
        // one read in each later round.
        let expected: Vec<usize> = (block.len() - MAX_ROUNDS..block.len()).collect();
        assert_eq!(read, expected);
        assert!(readings.others.iter().all(Vec::is_empty));
    }

    #[test]
    fn choices_are_in_order_of_cost() {
        let reading = |number, cost| Reading {
            number,
            total: 5,
            row: [
                number as u8 ^ 0x5A,
                1,
                2,
                3,
                4,
                5,
                6,
                7,
                8,
                (number * number * 7) as u8,
            ],
            cost,
        };
        // Costs that give every pair a distinct total.
        let ranked = [(3, 0), (0, 1), (1, 2), (2, 4)].map(|(n, cost)| reading(n, cost));
        let size = Size { data: 2, total: 5 };
        let pairs = [(3, 0), (3, 1), (0, 1), (3, 2), (0, 2), (1, 2)];
        let chosen: Vec<Vec<usize>> = pairs
            .iter()
            .map(|&(a, b)| {
                let at = |n| ranked.iter().position(|r| r.number == n).unwrap();
                vec![at(a), at(b)]
            })
            .collect();
        assert_eq!(Choices::new(&ranked, 2).collect::<Vec<_>>(), chosen);
        // No three are lines of one message, so each pair yields a distinct
        // candidate.
        let readings = Readings {
            size,
            each: Vec::new(),
            others: Vec::new(),
        };
        let block = Block {
            lines: &[],
            readings: &readings,
        };
        let expected: Vec<Vec<u8>> = chosen
            .iter()
            .map(|chosen| Candidate::solve(&block, &ranked, chosen).message)
            .collect();
        let found: Vec<Vec<u8>> = block
            .candidates(&ranked)
            .into_iter()
            .map(|c| c.message)
            .collect();
        assert_eq!(found, expected);
        // None agrees with more than it was built from, so the first wins.
        let solved = block.likeliest(&ranked).unwrap();
        assert_eq!((&solved.message, solved.agreeing()), (&expected[0], 2));
        assert_eq!(solved.spare(size), 0);

        // Two readings of one line are never chosen together.
        let mut other = reading(0, 5);
        other.row[0] ^= 1;
        let ranked = [reading(0, 0), other, reading(1, 6)];
        assert_eq!(block.candidates(&ranked).len(), 2);
        assert!(block.candidates(&ranked[..2]).is_empty());
        assert!(block.likeliest(&ranked[..2]).is_none());
    }
}
