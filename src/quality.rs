//! Statistical randomness checks for new keys. They catch broken sources;
//! they can't show that a key is truly random (a cipher's output passes
//! every test here).
//!
//! The `openentropy-tests` battery (NIST SP 800-22 inspired; vendored in
//! `openentropy-tests/` with calibration fixes, so no test fails random data
//! more than ~1% of the time) runs on up to [`MAX_SAMPLES`] evenly spaced
//! samples of [`SAMPLE_LEN`] bytes (1,000,000 bits, the NIST convention), as
//! keys can be gigabytes. Every byte also goes through a [`Scan`]: two cheap
//! checks for what sampling would miss, a dead or badly skewed stretch
//! between samples.
//!
//! A truly random key can fail too: the battery with probability
//! [`FALSE_POSITIVE_RATE`], whatever the key's size, and each of the scan's
//! checks with at most [`SCAN_ALPHA`].

use crate::fsutil::read_full;
use crate::ui::plural;
use crate::units::format_size;
use anyhow::{Context, Result, bail};
use openentropy_tests::{TestResult, calculate_quality_score, run_all_tests};
use statrs::distribution::{ChiSquared, ContinuousCDF};
use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::ops::Range;

const SAMPLE_LEN: u64 = 125_000;
const MAX_SAMPLES: u64 = 256;

/// Probability that the battery fails a truly random key, of any size. It is
/// split equally between the tests that give a p-value, and each test's
/// share between its samples (see [`p_threshold`]): a union bound, which
/// holds as long as no test's p-values are too small as far into the tail as
/// its share reaches.
///
/// The tests that give no p-value get no share: none failed random data in
/// calibration (see `openentropy-tests/README.md`), and the one known to
/// fail any, min-entropy, requires enough data to fail fewer than 1 random
/// input in 10^10 (see `MIN_ENTROPY_BYTES` there). Nor does any test panic
/// on random data (see [`run_battery`]).
///
/// The ignored tests `false_positive_rate_of_small_keys` and
/// `false_positive_rate_of_sampled_keys` measure the rate, and fail if it is
/// exceeded: rerun them whenever the rate or the battery changes.
const FALSE_POSITIVE_RATE: f64 = 1.0 / 5000.0;

/// The p-value below which one sample fails a test with `samples` samples
/// and this `share` of [`FALSE_POSITIVE_RATE`] (Bonferroni correction).
fn p_threshold(samples: usize, share: f64) -> f64 {
    share / samples as f64
}

/// Formats a rate as `1 in 5,000`, rounded to two significant digits.
fn one_in(rate: f64) -> String {
    let keys = 1.0 / rate;
    let unit = 10f64.powi(keys.log10().floor() as i32 - 1).max(1.0);
    let digits = (((keys / unit).round() * unit) as u64).to_string();
    let mut grouped = String::new();
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            grouped.push(',');
        }
        grouped.push(digit);
    }
    format!("1 in {grouped}")
}

#[derive(Debug)]
struct TestSummary {
    name: String,
    samples: usize,
    failures: usize,
    min_p: Option<f64>,
    flagged: bool,
}

impl TestSummary {
    /// Whether the test fails the key, given its `share` of
    /// [`FALSE_POSITIVE_RATE`]. One failing sample is enough.
    fn fails(&self, share: f64) -> bool {
        match self.min_p {
            Some(p) => p < p_threshold(self.samples, share),
            // A metric-only test (entropy estimate, compressibility, ...):
            // see [`FALSE_POSITIVE_RATE`] on why any failure counts.
            None => self.failures > 0,
        }
    }
}

#[derive(Debug)]
struct Report {
    samples: usize,
    sample_len: u64,
    score: f64,
    tests: Vec<TestSummary>,
    skipped: usize,
    /// Samples without results: a test panicked (see [`run_battery`]).
    lost_samples: usize,
}

impl Report {
    fn is_poor(&self) -> bool {
        self.tests.is_empty() || self.lost_samples > 0 || self.tests.iter().any(|t| t.flagged)
    }

    fn flagged(&self) -> impl Iterator<Item = &TestSummary> {
        self.tests.iter().filter(|t| t.flagged)
    }

    fn print(&self) {
        let samples = plural(self.samples, "sample", "samples");
        let skipped = if self.skipped > 0 {
            format!(" ({} skipped: not enough data)", self.skipped)
        } else {
            String::new()
        };
        eprintln!(
            "randomness tests: {} {samples} of {}, {} {}{skipped}; quality score {:.1}/100",
            self.samples,
            format_size(self.sample_len),
            self.tests.len(),
            plural(self.tests.len(), "test", "tests"),
            self.score,
        );
        // `tests` can also be empty because samples were lost.
        if self.tests.is_empty() && self.lost_samples == 0 {
            eprintln!("  the key is too small to be tested");
            return;
        }
        if self.sample_len < SAMPLE_LEN {
            eprintln!("  note: small keys can only be tested weakly");
        }
        if self.lost_samples > 0 {
            eprintln!(
                "  FAILED  the tests crashed on {} of {} {samples} (see the panic above)",
                self.lost_samples, self.samples,
            );
        }
        for t in self.flagged() {
            let p = t
                .min_p
                .map(|p| format!(", lowest p = {p:.2e}"))
                .unwrap_or_default();
            eprintln!(
                "  FAILED  {:<26} failed in {}/{} {}{p}",
                t.name,
                t.failures,
                t.samples,
                plural(t.samples, "sample", "samples")
            );
        }
    }
}

/// Bytes per block of the whole-key scan. Small, so that a bad stretch isn't
/// diluted by the good pad around it; large enough for a chi-squared test of
/// its 256 byte counts (64 expected of each).
const SCAN_BLOCK: usize = 16 * 1024;

/// The shortest block that is tested for uniformity (16 expected of each
/// byte value).
///
/// What a key has past its last whole block is a block of its own if it is
/// at least this long. A shorter tail is extended backwards to this length,
/// so that a source that failed near the end of the key isn't missed. Only a
/// key shorter than this has no block to test.
const SCAN_MIN_BLOCK: usize = 4096;

/// For each of the scan's two checks, the probability of flagging a truly
/// random key of any size. Far stricter than the battery's rate, with a wide
/// margin: the scan covers up to millions of blocks, a dead or skewed
/// stretch is off by hundreds of standard deviations, and the chi-squared
/// distribution only approximates the far tail of the block statistic.
const SCAN_ALPHA: f64 = 1e-9;

/// Degrees of freedom of a block's 256 byte counts.
const BYTE_DF: f64 = 255.0;

#[derive(Debug, Clone, PartialEq)]
struct Scan {
    /// Blocks tested for uniformity.
    blocks: u64,
    /// Blocks whose byte counts are too uneven for a random source (stuck or
    /// skewed bits, text) or too even (a counter).
    bad_blocks: u64,
    first_bad_block: Option<u64>,
    /// Length and offset of the longest run of one byte value.
    longest_run: u64,
    longest_run_at: u64,
    /// The shortest run that fails the key (see [`run_limit`]).
    run_limit: u64,
}

impl Scan {
    fn is_poor(&self) -> bool {
        self.bad_blocks > 0 || self.longest_run >= self.run_limit
    }

    fn print(&self) {
        let blocks = plural(self.blocks, "block", "blocks");
        eprintln!(
            "whole-key scan: {} {blocks} of up to {}, longest run of identical bytes {}",
            self.blocks,
            format_size(SCAN_BLOCK as u64),
            self.longest_run,
        );
        if let Some(at) = self.first_bad_block {
            eprintln!(
                "  FAILED  {} of {} {blocks} don't look random, the first at offset {at} ({})",
                self.bad_blocks,
                self.blocks,
                format_size(at)
            );
        }
        if self.longest_run >= self.run_limit {
            eprintln!(
                "  FAILED  {} identical bytes in a row at offset {} ({}); a random key of this size has fewer than {}",
                self.longest_run,
                self.longest_run_at,
                format_size(self.longest_run_at),
                self.run_limit
            );
        }
    }
}

/// The shortest run of identical bytes that a random key of `size` bytes
/// contains with probability below [`SCAN_ALPHA`]. A run of r bytes starts at
/// a given position with probability 256^-(r-1).
fn run_limit(size: u64) -> u64 {
    let positions = (size.max(1)) as f64;
    ((positions / SCAN_ALPHA).log2() / 8.0).ceil() as u64 + 1
}

/// Bounds on the chi-squared statistic of a block's byte counts: outside
/// them, the block is flagged. Each of the `blocks` tests gets an equal share
/// of [`SCAN_ALPHA`] (Bonferroni), split between the two tails.
fn uniformity_bounds(blocks: u64) -> (f64, f64) {
    let dist = ChiSquared::new(BYTE_DF).expect("valid degrees of freedom");
    let tail = SCAN_ALPHA / blocks.max(1) as f64 / 2.0;
    // Bisect the tail functions themselves: they are accurate far into the
    // tails, which a generic quantile function needn't be.
    let solve = |mut inside: f64, mut outside: f64, tail_prob: &dyn Fn(f64) -> f64| {
        for _ in 0..200 {
            let mid = (inside + outside) / 2.0;
            if tail_prob(mid) > tail {
                inside = mid;
            } else {
                outside = mid;
            }
        }
        outside
    };
    let lower = solve(BYTE_DF, 0.0, &|x| dist.cdf(x));
    let upper = solve(BYTE_DF, 1e6, &|x| dist.sf(x));
    (lower, upper)
}

/// Pearson's chi-squared statistic of a block's byte counts against uniform.
fn byte_chi_squared(counts: &[u32; 256], len: usize) -> f64 {
    let expected = len as f64 / 256.0;
    counts
        .iter()
        .map(|&c| {
            let d = c as f64 - expected;
            d * d
        })
        .sum::<f64>()
        / expected
}

/// Scans `reader`. `size` is its length, which the thresholds depend on.
fn scan(mut reader: impl Read, size: u64) -> io::Result<Scan> {
    let block_len = SCAN_BLOCK as u64;
    // The whole blocks, and one for a tail (see [`SCAN_MIN_BLOCK`]).
    let short = !size.is_multiple_of(block_len) && size >= SCAN_MIN_BLOCK as u64;
    let blocks = size / block_len + u64::from(short);
    let (lower, upper) = uniformity_bounds(blocks);

    let mut result = Scan {
        blocks,
        bad_blocks: 0,
        first_bad_block: None,
        longest_run: 0,
        longest_run_at: 0,
        run_limit: run_limit(size),
    };
    let mut buf = vec![0u8; SCAN_BLOCK];
    // The end of the previous block, for extending a short tail.
    let mut before: Vec<u8> = Vec::with_capacity(SCAN_MIN_BLOCK);
    let mut offset = 0u64;
    let (mut run_byte, mut run_at, mut run_len) = (0u8, 0u64, 0u64);

    loop {
        let n = read_full(&mut reader, &mut buf)?;
        let block = &buf[..n];
        if block.is_empty() {
            break;
        }

        let mut counts = [0u32; 256];
        for (i, &b) in block.iter().enumerate() {
            counts[b as usize] += 1;
            if run_len > 0 && b == run_byte {
                run_len += 1;
            } else {
                (run_byte, run_at, run_len) = (b, offset + i as u64, 1);
            }
            if run_len > result.longest_run {
                (result.longest_run, result.longest_run_at) = (run_len, run_at);
            }
        }

        // Extend a short tail backwards; `before` is empty in the first block.
        let made_up = SCAN_MIN_BLOCK.saturating_sub(n).min(before.len());
        for &b in &before[before.len() - made_up..] {
            counts[b as usize] += 1;
        }
        let tested = n + made_up;
        if tested >= SCAN_MIN_BLOCK {
            let chi2 = byte_chi_squared(&counts, tested);
            if !(lower..=upper).contains(&chi2) {
                result.bad_blocks += 1;
                result
                    .first_bad_block
                    .get_or_insert(offset - made_up as u64);
            }
        }
        offset += n as u64;
        if n < buf.len() {
            break;
        }
        before.clear();
        before.extend_from_slice(&block[n - SCAN_MIN_BLOCK..]);
    }
    Ok(result)
}

fn scan_file(key: &mut File) -> Result<Scan> {
    (|| {
        let size = key.metadata()?.len();
        key.rewind()?;
        scan(BufReader::with_capacity(1 << 20, &mut *key), size)
    })()
    .context("could not read the key")
}

/// Runs the battery and the scan on `key`. Errors if the key fails either,
/// or couldn't be tested: it is too small for every test, or a test
/// panicked. Does nothing if `skip` (`--skip-tests`).
///
/// `key` is an open file, not a path: a key that is being added is read only
/// through its temporary file's handle (see `fsutil::TempFile`).
pub fn check_key(key: &mut File, skip: bool) -> Result<()> {
    if skip {
        eprintln!("randomness tests skipped (--skip-tests)");
        return Ok(());
    }
    eprintln!("running randomness tests...");
    let report = analyze_file(key)?;
    let scan = scan_file(key)?;
    report.print();
    scan.print();
    if !report.is_poor() && !scan.is_poor() {
        eprintln!("  no problems found");
        return Ok(());
    }
    // If a panicked test is all that is wrong, the key is untested, not bad:
    // it is still rejected, but the error blames the test.
    if report.lost_samples > 0 && report.flagged().next().is_none() && !scan.is_poor() {
        bail!(
            "key discarded: the randomness tests crashed, so it could not be tested. That is \
             a bug in a test, and says nothing about the key. --skip-tests adds a key without \
             testing it"
        );
    }
    bail!(
        "key discarded: it failed the randomness tests (false positive rate: {}). \
         --skip-tests adds a key without testing it",
        false_positive_note(scan.is_poor())
    )
}

/// Error-message text giving the false positive rate of what failed: the
/// scan's if the scan failed, whatever else did (it is the lower), and
/// otherwise the battery's.
fn false_positive_note(scan_failed: bool) -> String {
    if scan_failed {
        // A union bound over its two checks.
        let rate = one_in(2.0 * SCAN_ALPHA);
        format!("at most {rate} truly random keys fail the whole-key scan")
    } else {
        let rate = one_in(FALSE_POSITIVE_RATE);
        format!("about {rate} truly random keys fail one of the sampled tests")
    }
}

fn analyze_file(key: &mut File) -> Result<Report> {
    let samples = read_samples(key).context("could not read the key")?;
    Ok(analyze_samples(&samples))
}

/// The battery's sample ranges in a key of `size` bytes: up to
/// [`MAX_SAMPLES`] of [`SAMPLE_LEN`] bytes, evenly spaced from the start of
/// the key to its end. A key no longer than [`SAMPLE_LEN`] is one sample.
fn sample_ranges(size: u64) -> Vec<Range<u64>> {
    let (count, len) = if size <= SAMPLE_LEN {
        (1, size)
    } else {
        ((size / SAMPLE_LEN).min(MAX_SAMPLES), SAMPLE_LEN)
    };
    (0..count)
        .map(|i| {
            let start = if count == 1 {
                0
            } else {
                i * (size - len) / (count - 1)
            };
            start..start + len
        })
        .collect()
}

fn read_samples(key: &mut File) -> Result<Vec<Vec<u8>>> {
    let size = key.metadata()?.len();
    if size == 0 {
        bail!("key is empty");
    }
    sample_ranges(size)
        .into_iter()
        .map(|range| {
            let mut sample = vec![0u8; (range.end - range.start) as usize];
            key.seek(SeekFrom::Start(range.start))?;
            key.read_exact(&mut sample)?;
            Ok(sample)
        })
        .collect()
}

fn analyze_samples(samples: &[Vec<u8>]) -> Report {
    let sample_len = samples.iter().map(|s| s.len() as u64).max().unwrap_or(0);
    summarize(run_battery(samples), sample_len)
}

/// Runs the battery on each of `samples` and returns their results in order.
/// A sample that a test panicked on has none, which fails the key (see
/// [`Report::lost_samples`]): untested must not count as passed.
///
/// No test panics on random data of any size (see the test
/// `no_test_crashes_on_random_data`), so a panic is a bug in a test. It
/// isn't hidden: it prints its message, and ends only its sample's thread.
fn run_battery(samples: &[Vec<u8>]) -> Vec<Vec<TestResult>> {
    // One sample per CPU at a time: each needs ~50 MB while being tested.
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    let mut results = Vec::with_capacity(samples.len());
    for batch in samples.chunks(threads) {
        std::thread::scope(|scope| {
            let handles: Vec<_> = batch
                .iter()
                .map(|sample| scope.spawn(|| run_all_tests(sample)))
                .collect();
            for handle in handles {
                results.push(handle.join().unwrap_or_default());
            }
        });
    }
    results
}

fn summarize(results: Vec<Vec<TestResult>>, sample_len: u64) -> Report {
    let samples = results.len();
    let test_count = results.iter().map(Vec::len).max().unwrap_or(0);
    let mut tests = Vec::new();
    let mut skipped = 0;
    let mut scored = Vec::new();

    for i in 0..test_count {
        // Not empty: `i` is within the longest list of results.
        let column: Vec<&TestResult> = results.iter().filter_map(|r| r.get(i)).collect();
        let name = column[0].name.clone();
        let valid: Vec<&TestResult> = column
            .into_iter()
            .filter(|r| !r.is_inapplicable())
            .collect();
        if valid.is_empty() {
            skipped += 1;
            continue;
        }

        let failures = valid.iter().filter(|r| !r.passed).count();
        // For a test that gives p-values, a result without one (or with NaN)
        // counts as p = 0.
        let min_p = valid.iter().any(|r| r.p_value.is_some()).then(|| {
            valid
                .iter()
                .map(|r| r.p_value.filter(|p| !p.is_nan()).unwrap_or(0.0))
                .fold(f64::INFINITY, f64::min)
        });
        scored.extend(valid.iter().map(|r| (*r).clone()));
        tests.push(TestSummary {
            name,
            samples: valid.len(),
            failures,
            min_p,
            // Set below, once it is known how many tests share the rate.
            flagged: false,
        });
    }

    let with_p = tests.iter().filter(|t| t.min_p.is_some()).count();
    let share = FALSE_POSITIVE_RATE / with_p.max(1) as f64;
    for test in &mut tests {
        test.flagged = test.fails(share);
    }

    Report {
        samples,
        sample_len,
        score: calculate_quality_score(&scored),
        tests,
        skipped,
        // Empty only if a test panicked (see [`run_battery`]).
        lost_samples: results.iter().filter(|r| r.is_empty()).count(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_LEN: usize = 2_000_000;

    fn random(n: usize) -> Vec<u8> {
        let mut v = vec![0u8; n];
        getrandom::fill(&mut v).unwrap();
        v
    }

    /// The samples that `read_samples` takes from a key holding `data`.
    fn samples_of(data: &[u8]) -> Vec<Vec<u8>> {
        sample_ranges(data.len() as u64)
            .into_iter()
            .map(|range| data[range.start as usize..range.end as usize].to_vec())
            .collect()
    }

    #[test]
    fn samples_are_spread_over_the_whole_key() {
        let one = |len: u64| -> Vec<Range<u64>> { std::iter::once(0..len).collect() };
        assert_eq!(sample_ranges(0), one(0));
        assert_eq!(sample_ranges(1000), one(1000));
        assert_eq!(sample_ranges(SAMPLE_LEN), one(SAMPLE_LEN));
        // Too small for two non-overlapping samples.
        assert_eq!(sample_ranges(2 * SAMPLE_LEN - 1), one(SAMPLE_LEN));
        assert_eq!(
            sample_ranges(3 * SAMPLE_LEN),
            [0..125_000, 125_000..250_000, 250_000..375_000]
        );
        for size in [1_000_000, KEY_LEN as u64, u32::MAX as u64] {
            let ranges = sample_ranges(size);
            assert_eq!(ranges.len() as u64, (size / SAMPLE_LEN).min(MAX_SAMPLES));
            assert_eq!(ranges[0].start, 0);
            assert_eq!(ranges.last().unwrap().end, size);
            assert!(ranges.iter().all(|r| r.end - r.start == SAMPLE_LEN));
            assert!(ranges.windows(2).all(|pair| pair[0].end <= pair[1].start));
        }
    }

    fn assert_flagged(label: &str, data: Vec<u8>) {
        let report = analyze_samples(&samples_of(&data));
        assert!(report.is_poor(), "{label} should be flagged: {report:#?}");
    }

    fn assert_clean(label: &str, data: Vec<u8>) {
        let report = analyze_samples(&samples_of(&data));
        let flagged: Vec<_> = report.flagged().collect();
        assert!(
            !report.is_poor(),
            "{label} should pass, flagged: {flagged:#?}"
        );
    }

    #[test]
    fn accepts_getrandom() {
        assert_clean("getrandom 2 MB", random(KEY_LEN));
        assert_clean("getrandom 50 kB", random(50_000));
    }

    #[test]
    fn flags_bad_sources() {
        assert_flagged("zeros", vec![0; KEY_LEN]);
        assert_flagged("counter", (0..KEY_LEN).map(|i| i as u8).collect());
        assert_flagged(
            "biased bits",
            random(KEY_LEN)
                .chunks(2)
                .flat_map(|c| [c[0] & c[1], c[0] | c[1]])
                .collect(),
        );
        let mut state = 1u32;
        assert_flagged(
            "lcg low byte",
            (0..KEY_LEN)
                .map(|_| {
                    state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                    state as u8
                })
                .collect(),
        );
        let letters = b"abcdefghijklmnopqrstuvwxyz      ";
        assert_flagged(
            "random text",
            random(KEY_LEN)
                .iter()
                .map(|b| letters[(b & 31) as usize])
                .collect(),
        );
        assert_flagged("7-bit", random(KEY_LEN).iter().map(|b| b & 0x7f).collect());
        // A 32-bit maximal LFSR: passes most tests, but not linear complexity.
        let mut lfsr_state = 0xACE1_u32;
        assert_flagged(
            "lfsr",
            (0..KEY_LEN)
                .map(|_| {
                    let mut byte = 0u8;
                    for _ in 0..8 {
                        let s = lfsr_state;
                        let bit = ((s >> 31) ^ (s >> 21) ^ (s >> 1) ^ s) & 1;
                        lfsr_state = (s << 1) | bit;
                        byte = (byte << 1) | bit as u8;
                    }
                    byte
                })
                .collect(),
        );
        // 2 kB of zeros in each sample (the 16 samples tile the key).
        let mut holes = random(KEY_LEN);
        for chunk in holes.chunks_mut(SAMPLE_LEN as usize) {
            chunk[..2_000].fill(0);
        }
        assert_flagged("random with holes", holes);
    }

    #[test]
    fn small_keys() {
        assert_flagged("tiny zeros", vec![0; 2_000]);
        let report = analyze_samples(&[vec![1, 2, 3]]);
        assert!(report.is_poor(), "untestable keys are refused");
    }

    fn result(name: &str, passed: bool, p_value: Option<f64>, details: &str) -> TestResult {
        TestResult {
            name: name.to_string(),
            passed,
            p_value,
            statistic: 0.0,
            details: details.to_string(),
            grade: if passed { 'A' } else { 'F' },
        }
    }

    #[test]
    fn a_sample_that_was_not_tested_fails_the_key() {
        let sample = || {
            vec![
                result("Fine", true, Some(0.5), "ok"),
                result("Metric", true, None, "ratio=0.99"),
                result("Short", false, None, "Insufficient data: need 100, got 3"),
            ]
        };
        // A test with too little data is skipped, which fails nothing.
        let clean = summarize((0..8).map(|_| sample()).collect(), SAMPLE_LEN);
        assert!(!clean.is_poor(), "{clean:#?}");
        assert_eq!((clean.tests.len(), clean.skipped), (2, 1));
        assert_eq!(clean.lost_samples, 0);

        // One sample of eight without results fails the key, though no test
        // is flagged: each passed the seven samples that it ran on.
        let lost = |i| if i == 5 { Vec::new() } else { sample() };
        let report = summarize((0..8).map(lost).collect(), SAMPLE_LEN);
        assert_eq!((report.samples, report.lost_samples), (8, 1));
        assert!(report.is_poor(), "{report:#?}");
        assert_eq!(report.flagged().count(), 0);
        assert!(report.tests.iter().all(|test| test.samples == 7));
        assert_eq!(report.skipped, 1, "only the test without enough data");

        let report = summarize(vec![Vec::new(), Vec::new()], SAMPLE_LEN);
        assert_eq!((report.tests.len(), report.lost_samples), (0, 2));
        assert!(report.is_poor());
    }

    /// See [`run_battery`].
    #[test]
    fn no_test_crashes_on_random_data() {
        let sizes = (1..=300)
            .chain((301..=4200).step_by(97))
            .chain([8_192, 20_000, 50_000, 125_000]);
        for size in sizes {
            let results = run_battery(&[random(size)]);
            assert!(
                !results[0].is_empty(),
                "a test panicked on {size} random bytes"
            );
        }
    }

    fn scan_bytes(data: &[u8]) -> Scan {
        scan(data, data.len() as u64).unwrap()
    }

    #[test]
    fn thresholds_add_up_to_the_false_positive_rate() {
        let close = |a: f64, b: f64| assert!((a / b - 1.0).abs() < 1e-9, "{a} vs {b}");
        for tests in 1..=31 {
            let share = FALSE_POSITIVE_RATE / tests as f64;
            for samples in 1..=MAX_SAMPLES as usize {
                // A union bound over the test's samples.
                let rate = samples as f64 * p_threshold(samples, share);
                close(rate * tests as f64, FALSE_POSITIVE_RATE);
            }
        }

        // The battery has 26 tests that give a p-value.
        let share = FALSE_POSITIVE_RATE / 26.0;
        close(p_threshold(1, share), 1.0 / 130_000.0);
        close(p_threshold(16, share), 1.0 / 2_080_000.0);
        assert_eq!(MAX_SAMPLES, 256);
        close(p_threshold(256, share), 1.0 / 33_280_000.0);
    }

    #[test]
    fn what_fails_a_test() {
        let test = |samples, failures, min_p| TestSummary {
            name: "Test".to_string(),
            samples,
            failures,
            min_p,
            flagged: false,
        };
        let share = FALSE_POSITIVE_RATE / 26.0;

        for samples in [1, 3, 4, 16, 256] {
            let p = p_threshold(samples, share);
            assert!(test(samples, 1, Some(p * 0.999)).fails(share));
            assert!(!test(samples, 1, Some(p * 1.001)).fails(share));
        }
        // `failures` (samples with p < 0.01) doesn't matter to a test that
        // gives p-values, however many there are: only its lowest p does.
        for (samples, failures) in [(2, 2), (3, 2), (4, 3), (16, 9), (16, 16), (256, 256)] {
            let test = test(samples, failures, Some(0.005));
            assert!(!test.fails(share), "{failures} of {samples}");
        }
        assert!(test(1, 1, None).fails(share));
        assert!(test(2, 1, None).fails(share));
        assert!(test(256, 1, None).fails(share));
        assert!(!test(256, 0, None).fails(share));
    }

    #[test]
    fn tests_share_the_false_positive_rate() {
        let battery = |with_p: usize, metric: usize, p: f64| {
            let with_p = (0..with_p).map(|i| {
                let p = if i == 0 { p } else { 0.5 };
                result(&format!("P{i}"), p >= 0.01, Some(p), "ok")
            });
            let metric = (0..metric).map(|i| result(&format!("M{i}"), true, None, "ratio=0.99"));
            summarize(vec![with_p.chain(metric).collect()], SAMPLE_LEN)
        };
        // Alone, a test has all of the rate: 1 in 5,000.
        assert!(battery(1, 0, 0.00019).is_poor());
        assert!(!battery(1, 0, 0.00021).is_poor());
        // Among 26, it has 1 in 130,000. A test without a p-value takes no
        // share, and nor does one that didn't have enough data.
        for metric in [0, 5] {
            assert!(!battery(26, metric, 0.00019).is_poor());
            assert!(battery(26, metric, 1.0 / 131_000.0).is_poor());
            assert!(!battery(26, metric, 1.0 / 129_000.0).is_poor());
        }
        let short = result("Short", false, None, "Insufficient data: need 100, got 3");
        let report = summarize(
            vec![vec![result("P", false, Some(0.00019), "low"), short]],
            SAMPLE_LEN,
        );
        assert!(report.is_poor());
        assert_eq!((report.tests.len(), report.skipped), (1, 1));
    }

    #[test]
    fn false_positive_notes() {
        assert_eq!(
            false_positive_note(false),
            "about 1 in 5,000 truly random keys fail one of the sampled tests"
        );
        assert_eq!(
            false_positive_note(true),
            "at most 1 in 500,000,000 truly random keys fail the whole-key scan"
        );
        assert_eq!(one_in(SCAN_ALPHA), "1 in 1,000,000,000");
        assert_eq!(one_in(1.0 / 1_234_567.0), "1 in 1,200,000");
        assert_eq!(one_in(0.3), "1 in 3");
    }

    /// 40 MB is more than the samples cover (256 samples are 32 MB), which
    /// leaves gaps between them.
    #[test]
    fn scan_finds_a_dead_stretch_between_samples() {
        let size = 40_000_000;
        let mut data = random(size);
        let dead = 130_000..150_000;
        data[dead.clone()].fill(0);
        // It is between the first two samples, which start 156,372 bytes
        // apart.
        let samples = sample_ranges(size as u64);
        assert_eq!(samples.len() as u64, MAX_SAMPLES);
        for sample in samples {
            assert!(sample.end <= dead.start as u64 || sample.start >= dead.end as u64);
        }

        let result = scan_bytes(&data);
        assert!(result.is_poor(), "{result:?}");
        assert!(result.longest_run >= 20_000, "{result:?}");
        assert!(
            (dead.start as u64 - 8..=dead.start as u64).contains(&result.longest_run_at),
            "{result:?}"
        );
        // One block is wholly inside it; the two at its edges are partly dead.
        assert!((1..=3).contains(&result.bad_blocks), "{result:?}");
        assert_eq!(
            result.first_bad_block,
            Some((dead.start / SCAN_BLOCK * SCAN_BLOCK) as u64)
        );
    }

    #[test]
    fn scan_finds_short_runs_and_skewed_blocks() {
        // A short stuck stretch, across a block boundary.
        let mut data = random(1_000_000);
        data[SCAN_BLOCK * 3 - 20..SCAN_BLOCK * 3 + 20].fill(0xff);
        let result = scan_bytes(&data);
        assert!(result.longest_run >= 40 && result.is_poor(), "{result:?}");
        assert_eq!(
            result.bad_blocks, 0,
            "too short to skew a block: {result:?}"
        );

        let limit = run_limit(1_000_000) as usize;
        for (len, poor) in [(limit - 1, false), (limit, true)] {
            let mut data: Vec<u8> = random(1_000_000);
            // Keep the neighbours from extending the run.
            data[5000 - 1] = 1;
            data[5000 + len] = 1;
            data[5000..5000 + len].fill(0);
            let result = scan_bytes(&data);
            assert_eq!(result.longest_run, len as u64, "{result:?}");
            assert_eq!(result.is_poor(), poor, "{result:?}");
        }

        // One block of text in an otherwise good key: no long runs, but not
        // uniform. (The 32 symbols are equiprobable: a more frequent one, like
        // the space in real text, would occasionally form a long run.)
        let letters = b"abcdefghijklmnopqrstuvwxyz .,;:!";
        let mut data = random(1_000_000);
        let at = SCAN_BLOCK * 20;
        for b in &mut data[at..at + SCAN_BLOCK] {
            *b = letters[(*b & 31) as usize];
        }
        let result = scan_bytes(&data);
        assert_eq!(
            (result.bad_blocks, result.first_bad_block),
            (1, Some(at as u64)),
            "{result:?}"
        );
        assert!(result.longest_run < result.run_limit, "{result:?}");

        // 4 kB with the top bit stuck: a quarter of a block. (2 kB skews a
        // block only marginally, and slips through a few percent of the time.)
        let mut data = random(1_000_000);
        for b in &mut data[at + 3000..at + 7000] {
            *b &= 0x7f;
        }
        assert_eq!(scan_bytes(&data).bad_blocks, 1);

        // A counter: perfectly even counts, which is too even.
        let counter: Vec<u8> = (0..200_000).map(|i| i as u8).collect();
        let result = scan_bytes(&counter);
        assert_eq!(result.bad_blocks, result.blocks, "{result:?}");
        assert!(result.longest_run < result.run_limit);

        // Too small for the uniformity test: the run check catches it.
        assert!(scan_bytes(&[7; 100]).is_poor());
    }

    /// See [`SCAN_MIN_BLOCK`].
    #[test]
    fn scan_tests_the_end_of_a_key() {
        let letters = b"abcdefghijklmnopqrstuvwxyz .,;:!";
        let min = SCAN_MIN_BLOCK;
        for tail in [0, 1, 1000, 4000, min - 1, min, min + 1, 10_000] {
            let size = 8 * SCAN_BLOCK + tail;
            let mut data = random(size);
            let result = scan_bytes(&data);
            assert_eq!(result.blocks, 8 + u64::from(tail > 0), "{tail}");
            assert!(!result.is_poor(), "{tail}: {result:?}");

            // The last 4000 bytes are skewed, with no long run in them.
            for b in &mut data[size - 4000..] {
                *b = letters[(*b & 31) as usize];
            }
            let result = scan_bytes(&data);
            assert!(result.longest_run < result.run_limit, "{tail}: {result:?}");
            // They are in the last whole block unless the tail holds them
            // all, and in the tail's block if there is a tail.
            let whole = usize::from(tail < 4000);
            let end = usize::from(tail > 0);
            assert_eq!(result.bad_blocks as usize, whole + end, "{tail}");
            // A short tail's block starts `SCAN_MIN_BLOCK` before the end.
            let last = size - tail.max(min);
            let first = if whole == 1 { 7 * SCAN_BLOCK } else { last };
            assert_eq!(result.first_bad_block, Some(first as u64), "{tail}");
        }

        // A key of at most one block is tested from `SCAN_MIN_BLOCK` bytes.
        for (size, blocks) in [(min - 1, 0), (min, 1), (SCAN_BLOCK - 1, 1), (SCAN_BLOCK, 1)] {
            let result = scan_bytes(&random(size));
            assert_eq!(result.blocks, blocks, "{size}");
            assert!(!result.is_poor(), "{size}: {result:?}");
            let text: Vec<u8> = (random(size).iter())
                .map(|b| letters[(b & 31) as usize])
                .collect();
            assert_eq!(scan_bytes(&text).bad_blocks, blocks, "{size}");
        }
    }

    #[test]
    fn scan_thresholds() {
        // A run of r bytes at one of n positions: n * 256^-(r-1) <= 1e-9.
        assert_eq!(run_limit(0), 5);
        assert_eq!(run_limit(1), 5);
        assert_eq!(run_limit(1_000_000), 8);
        assert_eq!(run_limit(u32::MAX as u64), 9);
        assert_eq!(run_limit(u64::MAX), 13);
        for size in [1u64, 1000, 1 << 20, 1 << 32, 1 << 50] {
            let r = run_limit(size) as i32;
            assert!(size as f64 * 256f64.powi(-(r - 1)) <= SCAN_ALPHA);
            assert!(size as f64 * 256f64.powi(-(r - 2)) > SCAN_ALPHA);
        }

        // Chi-squared (255 degrees of freedom) critical values for a tail of
        // 1e-9 / blocks / 2, from the closed form for half-integer shapes
        // evaluated with 80 digits.
        for (blocks, lower, upper) in [
            (1, 140.244993543, 418.017151508),
            (122, 129.645721369, 441.046978534),
            (262_144, 115.644041620, 474.956282072),
            (1 << 40, 94.570340892, 535.639722482),
        ] {
            let (lo, hi) = uniformity_bounds(blocks);
            assert!(
                (lo - lower).abs() < 1e-6,
                "{blocks} blocks: {lo} vs {lower}"
            );
            assert!(
                (hi - upper).abs() < 1e-6,
                "{blocks} blocks: {hi} vs {upper}"
            );
        }

        let mut counts = [64u32; 256];
        assert_eq!(byte_chi_squared(&counts, 16_384), 0.0);
        counts[0] += 8;
        counts[1] -= 8;
        assert_eq!(byte_chi_squared(&counts, 16_384), 2.0);
    }

    /// Calibration: `cargo test --release -- --ignored scan_false_positives --nocapture`
    #[test]
    #[ignore]
    fn scan_false_positives() {
        // 1.6 GB of OS randomness per key size, capped at 20,000 keys.
        let mut flagged = 0;
        let mut longest = 0;
        for size in [100, 5_000, 70_000, 1_000_000, 64_000_000] {
            let keys = (8_000_000_000u64 / 5 / size as u64).min(20_000);
            for _ in 0..keys {
                let result = scan_bytes(&random(size));
                longest = longest.max(result.longest_run);
                if result.is_poor() {
                    flagged += 1;
                    eprintln!("false positive ({size} bytes): {result:?}");
                }
            }
        }
        eprintln!("{flagged} false positives; longest run seen: {longest}");
        assert_eq!(flagged, 0);
    }

    /// Calibration: `cargo test --release -- --ignored per_test_rates --nocapture`
    #[test]
    #[ignore]
    fn per_test_rates() {
        let samples: Vec<Vec<u8>> = (0..400).map(|_| random(SAMPLE_LEN as usize)).collect();
        let results = run_battery(&samples);
        for i in 0..results[0].len() {
            let name = &results[0][i].name;
            let col: Vec<&TestResult> = results
                .iter()
                .map(|r| &r[i])
                .filter(|r| !r.is_inapplicable())
                .collect();
            if col.is_empty() {
                eprintln!("{name:<28} never applicable");
                continue;
            }
            let fails = col.iter().filter(|r| !r.passed).count();
            let strong = col
                .iter()
                .filter(|r| r.p_value.is_some_and(|p| p < 1e-4))
                .count();
            let has_p = col.iter().any(|r| r.p_value.is_some());
            eprintln!(
                "{name:<28} p={} ran={:>3}/{} fail={:>5.1}% p<1e-4={:>5.1}%  e.g. {}",
                if has_p { "y" } else { "n" },
                col.len(),
                results.len(),
                fails as f64 / col.len() as f64 * 100.0,
                strong as f64 / col.len() as f64 * 100.0,
                col[0].details
            );
        }
    }

    /// Batches per calibration of the battery's false positive rate, unless
    /// `CALIBRATION_BATCHES` is set: enough for [`FALSE_POSITIVE_RATE`] to
    /// allow 50 failures among keys that come 1000 to a batch (250 batches
    /// at 1 in 5000). With too few keys for more than a handful to fail, a
    /// battery that fails twice as many as it should still passes (see
    /// [`few_enough`]).
    fn calibration_batches() -> usize {
        let enough = (50.0 / (1000.0 * FALSE_POSITIVE_RATE)).round() as usize;
        std::env::var("CALIBRATION_BATCHES")
            .ok()
            .and_then(|batches| batches.parse().ok())
            .unwrap_or(enough)
    }

    /// Prints how many of `keys` truly random keys failed the battery, and
    /// returns whether that is no more than [`FALSE_POSITIVE_RATE`] allows,
    /// to within 4 standard deviations.
    fn few_enough(label: &str, keys: usize, failed: usize) -> bool {
        let expected = keys as f64 * FALSE_POSITIVE_RATE;
        let deviation = expected.sqrt();
        eprintln!(
            "{label:>12}: {failed:>4} of {keys:>6} keys failed ({}), at most {expected:.1} +- \
             {deviation:.1} expected",
            one_in(failed.max(1) as f64 / keys as f64),
        );
        failed as f64 <= expected + 4.0 * deviation
    }

    /// Calibration: `cargo test --release -- --ignored false_positive_rate_of_small_keys --nocapture`
    ///
    /// Keys smaller than a sample. A batch is 1000 keys of each size.
    #[test]
    #[ignore]
    fn false_positive_rate_of_small_keys() {
        let batches = calibration_batches();
        let mut over = Vec::new();
        for size in [1024, 4096, 16_384, 50_000] {
            let mut failed = 0;
            for _ in 0..batches {
                let keys: Vec<Vec<u8>> = (0..1000).map(|_| random(size)).collect();
                let reports = run_battery(&keys)
                    .into_iter()
                    .map(|results| summarize(vec![results], size as u64));
                failed += reports.filter(Report::is_poor).count();
            }
            if !few_enough(&format!("{size} bytes"), batches * 1000, failed) {
                over.push(size);
            }
        }
        assert!(over.is_empty(), "more keys failed than should: {over:?}");
    }

    /// Calibration: `cargo test --release -- --ignored false_positive_rate_of_sampled_keys --nocapture`
    ///
    /// Keys of 1 to [`MAX_SAMPLES`] samples. A batch is 1024 samples, grouped
    /// into keys of each number of samples in turn, so it is only 4 keys of
    /// 256 samples: the default number of batches (25 minutes or so) says
    /// little about those, and four times as many only that they don't fail
    /// several times too often.
    #[test]
    #[ignore]
    fn false_positive_rate_of_sampled_keys() {
        let sample_counts = [1, 2, 3, 4, 5, 8, 16, 64, 256];
        let mut keys = [0; 9];
        let mut failed = [0; 9];
        let mut culprits = std::collections::BTreeMap::<String, usize>::new();
        for _ in 0..calibration_batches() {
            let samples: Vec<Vec<u8>> = (0..1024).map(|_| random(SAMPLE_LEN as usize)).collect();
            let results = run_battery(&samples);
            for (i, count) in sample_counts.iter().enumerate() {
                for key in results.chunks_exact(*count) {
                    let report = summarize(key.to_vec(), SAMPLE_LEN);
                    keys[i] += 1;
                    failed[i] += usize::from(report.is_poor());
                    for test in report.flagged() {
                        *culprits.entry(test.name.clone()).or_default() += 1;
                    }
                }
            }
        }
        let mut over = Vec::new();
        for (i, count) in sample_counts.into_iter().enumerate() {
            if !few_enough(&format!("{count} samples"), keys[i], failed[i]) {
                over.push(count);
            }
        }
        eprintln!("failed by: {culprits:#?}");
        assert!(over.is_empty(), "more keys failed than should: {over:?}");
    }
}
