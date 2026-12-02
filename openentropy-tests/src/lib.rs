//! NIST SP 800-22 inspired battery of 31 randomness tests. Each returns a
//! [`TestResult`] with a p-value (where the test has one), pass/fail, and a
//! letter grade. Where a statistic's own distribution can be computed, the
//! p-value comes from it rather than from the normal or chi-squared one it
//! tends to, so that p-values hold far into the tails (see the README).

use flate2::Compression;
use flate2::write::ZlibEncoder;
use rustfft::{FftPlanner, num_complex::Complex};
use statrs::distribution::{ChiSquared, ContinuousCDF, DiscreteCDF, Normal, Poisson, StudentsT};
use statrs::function::beta::beta_reg;
use statrs::function::erf::erfc;
use statrs::function::factorial::ln_binomial;
use statrs::function::gamma::{digamma, gamma_lr, gamma_ur, ln_gamma};
use std::collections::HashMap;
use std::f64::consts::{PI, SQRT_2};
use std::io::Write;

// ═══════════════════════════════════════════════════════════════════════════════
// Core types
// ═══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone)]
pub struct TestResult {
    pub name: String,
    pub passed: bool,
    pub p_value: Option<f64>,
    pub statistic: f64,
    pub details: String,
    pub grade: char,
}

impl TestResult {
    pub fn grade_from_p(p: Option<f64>) -> char {
        match p {
            Some(p) if p >= 0.1 => 'A',
            Some(p) if p >= 0.01 => 'B',
            Some(p) if p >= 0.001 => 'C',
            Some(p) if p >= 0.0001 => 'D',
            _ => 'F',
        }
    }

    pub fn pass_from_p(p: Option<f64>, threshold: f64) -> bool {
        match p {
            Some(p) => p >= threshold,
            None => false,
        }
    }

    /// True if the test didn't run for lack of data. Such a result is
    /// reported as a failure, but says nothing about the data's randomness.
    pub fn is_inapplicable(&self) -> bool {
        self.details.starts_with(INSUFFICIENT_DATA)
    }
}

/// Prefix of the `details` of a test that had too little data, which
/// [`TestResult::is_inapplicable`] goes by.
const INSUFFICIENT_DATA: &str = "Insufficient data";

// ═══════════════════════════════════════════════════════════════════════════════
// Helpers
// ═══════════════════════════════════════════════════════════════════════════════

/// The bits of `data` as 0/1 bytes, MSB first.
fn to_bits(data: &[u8]) -> Vec<u8> {
    let mut bits = Vec::with_capacity(data.len() * 8);
    for &byte in data {
        for shift in (0..8).rev() {
            bits.push((byte >> shift) & 1);
        }
    }
    bits
}

fn insufficient(name: &str, needed: usize, got: usize) -> TestResult {
    TestResult {
        name: name.to_string(),
        passed: false,
        p_value: None,
        statistic: 0.0,
        details: format!("{INSUFFICIENT_DATA}: need {needed}, got {got}"),
        grade: 'F',
    }
}

/// Caps `p` at 1, keeping a NaN. Not `p.min(1.0)`: `f64::min` returns its
/// other operand for a NaN, so a p-value that couldn't be computed would
/// become 1, and pass. A NaN passes through this, [`smaller_p`] and
/// [`non_negative`] to the test's result, where it fails (see [`from_p`]).
fn at_most_one(p: f64) -> f64 {
    if p > 1.0 { 1.0 } else { p }
}

/// `a.min(b)`, but NaN if either is one (see [`at_most_one`]).
fn smaller_p(a: f64, b: f64) -> f64 {
    if a.is_nan() || b.is_nan() {
        f64::NAN
    } else {
        a.min(b)
    }
}

/// `x.max(0.0)`, for a rounding error below 0, but keeping a NaN (see
/// [`at_most_one`]): `f64::max` would make it 0, the middle of most
/// distributions here.
fn non_negative(x: f64) -> f64 {
    if x > 0.0 || x.is_nan() { x } else { 0.0 }
}

/// Two-sided p-value of a standard normal statistic, accurate far into the
/// tails.
fn two_sided_p(z: f64) -> f64 {
    erfc(z.abs() / SQRT_2)
}

/// Two-sided p-value of a statistic `z` standard deviations from its mean
/// whose distribution has this `skewness`: twice the tail on `z`'s side of
/// the gamma distribution with that skewness (mirrored if negative).
///
/// A normal tail would be off by a factor of about e^(skewness z^3 / 6) at
/// `z`, one way on one side and the other way on the other.
fn skewed_two_sided_p(z: f64, skewness: f64) -> f64 {
    if skewness.abs() < 1e-5 {
        return two_sided_p(z);
    }
    // With the long tail upwards, z is (G - shape) / sqrt(shape) for
    // G ~ Gamma(shape).
    let z = z * skewness.signum();
    let shape = 4.0 / (skewness * skewness);
    let g = shape + z * shape.sqrt();
    if g <= 0.0 {
        // Further out on the short side than the distribution reaches.
        return 0.0;
    }
    let tail = if z > 0.0 {
        gamma_ur(shape, g)
    } else {
        gamma_lr(shape, g)
    };
    at_most_one(2.0 * tail)
}

fn bonferroni(p_min: f64, k: usize) -> f64 {
    at_most_one(p_min * k as f64)
}

/// Result graded and judged by `p` (threshold 0.01). A NaN `p` becomes 0,
/// and fails.
fn from_p(name: &str, p: f64, statistic: f64, details: String) -> TestResult {
    let p = if p.is_nan() { 0.0 } else { p.clamp(0.0, 1.0) };
    TestResult {
        name: name.to_string(),
        passed: TestResult::pass_from_p(Some(p), 0.01),
        p_value: Some(p),
        statistic,
        details,
        grade: TestResult::grade_from_p(Some(p)),
    }
}

/// Exact P(X >= k) for X ~ Binomial(n, p), accurate however small: P(X = k)
/// times the sum of the ratios to it of the probabilities above it. Requires
/// `k >= n p`, so that the terms decrease.
fn binomial_upper_tail(k: u64, n: u64, p: f64) -> f64 {
    if k > n {
        return 0.0;
    }
    let ln_first = ln_binomial(n, k) + k as f64 * p.ln() + (n - k) as f64 * (1.0 - p).ln();
    let odds = p / (1.0 - p);
    let (mut term, mut sum) = (1.0, 1.0);
    for j in k..n {
        term *= (n - j) as f64 / (j + 1) as f64 * odds;
        sum += term;
        if term < sum * 1e-17 {
            break;
        }
    }
    at_most_one(ln_first.exp() * sum)
}

/// Exact two-sided p-value of a Binomial(n, p) count `k`: twice the tail on
/// `k`'s side of the mean.
///
/// A z-score's p-values are too small by up to a factor e^(z / 2 sd), as
/// the count moves in steps (29% at p = 0.01 for 100 fair bits). And unless
/// p = 1/2 the count is skewed, which the far tail feels at any size.
fn binomial_two_sided_p(k: u64, n: u64, p: f64) -> f64 {
    let tail = if k as f64 >= n as f64 * p {
        binomial_upper_tail(k, n, p)
    } else {
        binomial_upper_tail(n - k, n, 1.0 - p)
    };
    at_most_one(2.0 * tail)
}

/// Exact tail probability of the number of runs R among `ones` ones and
/// `zeros` zeros in random order (Wald & Wolfowitz 1940): P(R >= runs) if
/// `upper`, P(R <= runs) otherwise. Accurate however small for the tail on
/// `runs`' side of the mean, where the terms decrease.
///
/// P(R = 2k) = 2 g(k) and P(R = 2k + 1) = g(k) (n - 2k) / k, where
/// g(k) = C(ones - 1, k - 1) C(zeros - 1, k - 1) / C(n, ones).
fn runs_tail(runs: u64, ones: u64, zeros: u64, upper: bool) -> f64 {
    let n = ones + zeros;
    let k_max = ones.min(zeros);
    let k = (runs / 2).clamp(1, k_max);
    let ln_g = ln_binomial(ones - 1, k - 1) + ln_binomial(zeros - 1, k - 1) - ln_binomial(n, ones);
    // P(R = 2j) + P(R = 2j + 1), relative to g(j).
    let pair = |j: u64| 2.0 + (n - 2 * j) as f64 / j as f64;
    let odd = (n - 2 * k) as f64 / k as f64;
    // The tail's part of the pair that `runs` is in, relative to g(k).
    let mut sum = match (upper, runs.is_multiple_of(2)) {
        (true, true) | (false, false) => pair(k),
        (true, false) => odd,
        (false, true) => 2.0,
    };
    let mut g = 1.0;
    if upper {
        for j in k + 1..=k_max {
            g *= ((ones - j + 1) as f64 / (j - 1) as f64)
                * ((zeros - j + 1) as f64 / (j - 1) as f64);
            let term = g * pair(j);
            sum += term;
            if term < sum * 1e-17 {
                break;
            }
        }
    } else {
        for j in (1..k).rev() {
            g *= (j as f64 / (ones - j) as f64) * (j as f64 / (zeros - j) as f64);
            let term = g * pair(j);
            sum += term;
            if term < sum * 1e-17 {
                break;
            }
        }
    }
    at_most_one(ln_g.exp() * sum)
}

/// Saddlepoint approximation of an upper tail probability P(X >= x)
/// (Lugannani & Rice 1980), whose relative error stays small however far
/// out. With K the cumulant generating function of X and K'(s) = x, `w` is
/// sgn(s) sqrt(2 (s x - K(s))), and `u` is s sqrt(K''(s)) for a continuous
/// X, (1 - e^-s) sqrt(K''(s)) for an integer one (Daniels 1987). The lower
/// tail is the upper tail of -X: negate `w`, and `s` in `u`.
fn saddlepoint_tail(w: f64, u: f64) -> f64 {
    let normal = 0.5 * erfc(w / SQRT_2);
    if w.abs() < 1e-6 || u == 0.0 || !u.is_finite() {
        // At the mean, where the correction below is 0/0, or at the edge of
        // the statistic's range, where K'' vanishes.
        return normal;
    }
    if w > 38.0 {
        return 0.0;
    }
    let density = (-0.5 * w * w).exp() / (2.0 * PI).sqrt();
    (normal + density * (1.0 / u - 1.0 / w)).clamp(0.0, 1.0)
}

/// A square matrix that depends on a parameter, with its first two
/// derivatives.
#[derive(Clone, Copy)]
struct MatrixJet<const M: usize> {
    value: [[f64; M]; M],
    first: [[f64; M]; M],
    second: [[f64; M]; M],
    /// The logarithm of a factor that was divided out of all three.
    ln_scale: f64,
}

impl<const M: usize> MatrixJet<M> {
    fn times(&self, other: &Self) -> Self {
        let product =
            |a: &[[f64; M]; M], b: &[[f64; M]; M], into: &mut [[f64; M]; M], weight: f64| {
                for i in 0..M {
                    for k in 0..M {
                        let aik = a[i][k] * weight;
                        if aik != 0.0 {
                            for j in 0..M {
                                into[i][j] += aik * b[k][j];
                            }
                        }
                    }
                }
            };
        let mut result = MatrixJet {
            value: [[0.0; M]; M],
            first: [[0.0; M]; M],
            second: [[0.0; M]; M],
            ln_scale: self.ln_scale + other.ln_scale,
        };
        product(&self.value, &other.value, &mut result.value, 1.0);
        product(&self.first, &other.value, &mut result.first, 1.0);
        product(&self.value, &other.first, &mut result.first, 1.0);
        product(&self.second, &other.value, &mut result.second, 1.0);
        product(&self.first, &other.first, &mut result.second, 2.0);
        product(&self.value, &other.second, &mut result.second, 1.0);
        // Keep the entries near one: they grow or shrink exponentially.
        let largest = result
            .value
            .as_flattened()
            .iter()
            .fold(0.0f64, |m, v| m.max(v.abs()));
        if largest > 0.0 {
            for matrix in [&mut result.value, &mut result.first, &mut result.second] {
                for entry in matrix.as_flattened_mut() {
                    *entry /= largest;
                }
            }
            result.ln_scale += largest.ln();
        }
        result
    }
}

/// Distribution of the number of occurrences of an M-bit pattern in random
/// bits, as the template tests count them. The count is a sum over a Markov
/// chain (how much of the pattern the latest bits match), so its cumulant
/// generating function is exact, and its tail probabilities follow by
/// saddlepoint approximation. A z-score doesn't do for small p-values: the
/// occurrences of 1111 come in clumps, so their number is skewed.
struct PatternCount<const M: usize> {
    /// `step[matched][bit]`: the number of pattern bits matched after `bit`,
    /// and whether it completes an occurrence.
    step: [[(usize, bool); 2]; M],
}

impl<const M: usize> PatternCount<M> {
    /// `overlapping`: whether an occurrence may start inside the previous
    /// one. If not, the search starts over after each.
    fn new(pattern: &[u8; M], overlapping: bool) -> Self {
        // Length of the longest proper prefix of the pattern that `bits`
        // ends with.
        let matched = |bits: &[u8]| {
            (0..M.min(bits.len() + 1))
                .rev()
                .find(|&len| bits.ends_with(&pattern[..len]))
                .unwrap_or(0)
        };
        let mut step = [[(0, false); 2]; M];
        for (state, steps) in step.iter_mut().enumerate() {
            for bit in 0..2u8 {
                let mut bits = pattern[..state].to_vec();
                bits.push(bit);
                steps[bit as usize] = if bits == pattern {
                    (if overlapping { matched(&bits) } else { 0 }, true)
                } else {
                    (matched(&bits), false)
                };
            }
        }
        PatternCount { step }
    }

    /// K(s), K'(s) and K''(s) for the cumulant generating function K of the
    /// count in `n` bits. e^K(s) is the sum of the first row of the n-th
    /// power of the chain's transition matrix, with the transitions that
    /// complete an occurrence weighted by e^s.
    fn cgf(&self, n: u64, s: f64) -> (f64, f64, f64) {
        let mut base = MatrixJet {
            value: [[0.0; M]; M],
            first: [[0.0; M]; M],
            second: [[0.0; M]; M],
            ln_scale: 0.0,
        };
        let mut power = base;
        for state in 0..M {
            power.value[state][state] = 1.0;
            for (next, occurrence) in self.step[state] {
                if occurrence {
                    let weight = 0.5 * s.exp();
                    base.value[state][next] += weight;
                    base.first[state][next] += weight;
                    base.second[state][next] += weight;
                } else {
                    base.value[state][next] += 0.5;
                }
            }
        }
        let mut exponent = n;
        while exponent > 0 {
            if exponent & 1 == 1 {
                power = power.times(&base);
            }
            base = base.times(&base);
            exponent >>= 1;
        }
        let total: f64 = power.value[0].iter().sum();
        let first = power.first[0].iter().sum::<f64>() / total;
        let second = power.second[0].iter().sum::<f64>() / total;
        (total.ln() + power.ln_scale, first, second - first * first)
    }

    /// The count's mean and variance in `n` bits.
    fn moments(&self, n: u64) -> (f64, f64) {
        let (_, mean, variance) = self.cgf(n, 0.0);
        (mean, variance)
    }

    /// P(count >= `count`) if `upper`, P(count <= `count`) otherwise, in
    /// `n` random bits. For the tail on `count`'s side of the mean.
    fn tail(&self, n: u64, count: u64, upper: bool) -> f64 {
        if count == 0 {
            // No occurrence at all: e^K(-infinity).
            return if upper {
                1.0
            } else {
                self.cgf(n, f64::NEG_INFINITY).0.exp()
            };
        }
        // Solve K'(s) = count: Newton's method, kept inside a bracket.
        let target = count as f64;
        let (mut low, mut high) = (-30.0, 30.0);
        let mut s = 0.0;
        let (mut k, mut k2) = (0.0, 1.0);
        for _ in 0..200 {
            let (value, first, second) = self.cgf(n, s);
            (k, k2) = (value, second);
            let excess = first - target;
            if excess.abs() <= 1e-11 * target || high - low < 1e-13 {
                break;
            }
            if excess > 0.0 {
                high = s;
            } else {
                low = s;
            }
            let newton = s - excess / second;
            s = if newton > low && newton < high {
                newton
            } else {
                (low + high) / 2.0
            };
        }
        let side = if upper { 1.0 } else { -1.0 };
        let w = s.signum() * non_negative(2.0 * (s * target - k)).sqrt();
        let u = (1.0 - (-side * s).exp()) * non_negative(k2).sqrt();
        saddlepoint_tail(side * w, u)
    }

    /// Two-sided p-value of `count` occurrences in `n` bits: the tail on its
    /// side of the mean, doubled.
    fn two_sided_p(&self, n: u64, count: u64) -> f64 {
        let (mean, variance) = self.moments(n);
        if (count as f64 - mean).abs() < 0.02 * variance.sqrt() {
            // Near the mean both tails are a half, and their approximation
            // is a difference of two unbounded terms, lost to rounding.
            return 1.0;
        }
        at_most_one(2.0 * self.tail(n, count, count as f64 >= mean))
    }
}

/// The likelihood-ratio statistic G = 2 sum o ln(o / e) of `observed` counts
/// against the cell probabilities `probs`.
fn g_statistic(observed: &[u64], probs: &[f64]) -> f64 {
    let n = observed.iter().sum::<u64>() as f64;
    let g: f64 = observed
        .iter()
        .zip(probs)
        .filter(|(o, _)| **o > 0)
        .map(|(&o, &p)| o as f64 * (o as f64 / (n * p)).ln())
        .sum();
    non_negative(2.0 * g)
}

/// Likelihood-ratio (G) goodness-of-fit test of `observed` counts against the
/// cell probabilities `probs`. Returns the statistic (with Williams'
/// correction) and its p-value.
///
/// Used instead of Pearson's chi-squared, whose small p-values are too
/// small: its statistic grows with the square of a count whose probability
/// only falls off exponentially.
///
/// The p-value is exact if the counts can come out in at most
/// [`EXACT_OUTCOMES`] ways (see [`exact_g_test_p`]). Otherwise it is
/// chi-squared (cells - 1 degrees of freedom), unless some cell expects
/// fewer than [`SPARSE_CELL`] counts: then it is a saddlepoint
/// approximation of G's own distribution (see [`saddlepoint_g_test_p`]).
fn g_test(observed: &[u64], probs: &[f64]) -> (f64, f64) {
    let n = observed.iter().sum::<u64>();
    g_test_p(g_statistic(observed, probs), n, probs)
}

/// [`g_test`]'s result for `n` counts whose uncorrected likelihood-ratio
/// statistic is `g`.
fn g_test_p(g: f64, n: u64, probs: &[f64]) -> (f64, f64) {
    if g.is_nan() {
        // The distributions below would give a NaN statistic a p-value: 0
        // from one of them, and 1 from another.
        return (g, f64::NAN);
    }
    let cells = probs.len() as f64;
    let williams =
        1.0 + (probs.iter().map(|p| 1.0 / p).sum::<f64>() - 1.0) / (6.0 * n as f64 * (cells - 1.0));
    // The number of outcomes: C(n + cells - 1, cells - 1).
    let outcomes = ln_binomial(n + probs.len() as u64 - 1, probs.len() as u64 - 1).exp();
    let chi_squared = || ChiSquared::new(cells - 1.0).unwrap().sf(g / williams);
    let fewest_expected = probs
        .iter()
        .fold(f64::INFINITY, |min, &p| min.min(n as f64 * p));
    let p = if outcomes <= EXACT_OUTCOMES {
        exact_g_test_p(g, n, probs)
    } else if fewest_expected < SPARSE_CELL {
        saddlepoint_g_test_p(g, n, probs).unwrap_or_else(chi_squared)
    } else {
        chi_squared()
    };
    (g / williams, p)
}

/// The most outcomes that [`g_test`] enumerates for an exact p-value (a few
/// milliseconds' worth).
const EXACT_OUTCOMES: f64 = 1.5e6;

/// The expected count below which a cell is too sparse for the chi-squared
/// approximation of [`g_test`].
const SPARSE_CELL: f64 = 100.0;

/// Exact p-value of the likelihood-ratio statistic `g` of `n` counts against
/// the cell probabilities `probs`: the total probability of all the outcomes
/// whose statistic is at least `g`.
fn exact_g_test_p(g: f64, n: u64, probs: &[f64]) -> f64 {
    // What a count of c in each cell adds to G / 2, and to the logarithm of
    // the outcome's probability (but for the n! they all share).
    let tables: Vec<Vec<(f64, f64)>> = probs
        .iter()
        .map(|&p| {
            let mut ln_factorial = 0.0;
            (0..=n)
                .map(|c| {
                    let cf = c as f64;
                    if c > 0 {
                        ln_factorial += cf.ln();
                    }
                    let half_g = if c > 0 {
                        cf * (cf / (n as f64 * p)).ln()
                    } else {
                        0.0
                    };
                    (half_g, cf * p.ln() - ln_factorial)
                })
                .collect()
        })
        .collect();
    let ln_n_factorial: f64 = (1..=n).map(|c| (c as f64).ln()).sum();

    // Outcomes that tie with the observed one count, whatever the rounding.
    let threshold = g / 2.0 - 1e-9 * (1.0 + g);
    let mut total = 0.0;
    // Partial outcomes: the next cell to fill, the counts left for it and
    // those after it, and G / 2 and the log-probability so far.
    let mut stack: Vec<(usize, u64, f64, f64)> = vec![(0, n, 0.0, ln_n_factorial)];
    while let Some((cell, left, half_g, ln_prob)) = stack.pop() {
        let table = &tables[cell][..=left as usize];
        if cell + 1 == tables.len() {
            // Only if there is a single cell.
            let (cell_g, cell_p) = table[left as usize];
            if half_g + cell_g >= threshold {
                total += (ln_prob + cell_p).exp();
            }
        } else if cell + 2 == tables.len() {
            // The innermost loop: the last two cells share what is left.
            let last = &tables[cell + 1];
            for (count, (cell_g, cell_p)) in table.iter().enumerate() {
                let (last_g, last_p) = last[left as usize - count];
                if half_g + cell_g + last_g >= threshold {
                    total += (ln_prob + cell_p + last_p).exp();
                }
            }
        } else {
            for (count, (cell_g, cell_p)) in table.iter().enumerate() {
                stack.push((
                    cell + 1,
                    left - count as u64,
                    half_g + cell_g,
                    ln_prob + cell_p,
                ));
            }
        }
    }
    at_most_one(total)
}

/// One cell's part in [`saddlepoint_g_test_p`]. For a Poisson count c of
/// mean `lambda`, and h(c) = 2 c ln(c / lambda) (what the cell adds to G):
/// ln E[exp(theta h(c) + eta c)], then the means of h and c and their
/// variances and covariance (h, c, hh, hc, cc) under the distribution
/// tilted by that exponential. Counts above `n` are left out.
fn tilted_cell(lambda: f64, n: u64, theta: f64, eta: f64) -> [f64; 6] {
    let h = |c: f64| {
        if c > 0.0 {
            2.0 * c * (c / lambda).ln()
        } else {
            0.0
        }
    };
    // The tilted distribution is unimodal: sum outwards from its mode.
    let mode = (lambda * ((2.0 * theta + eta) / (1.0 - 2.0 * theta)).exp())
        .round()
        .clamp(0.0, n as f64);
    let ln_weight = |c: f64| c * lambda.ln() - lambda - ln_gamma(c + 1.0) + theta * h(c) + eta * c;
    let (ln_mode, h_mode) = (ln_weight(mode), h(mode));
    // Sums of the weights (relative to the mode's) times 1, h, c, hh, hc
    // and cc, with h and c taken from their values at the mode.
    let mut sums = [1.0, 0.0, 0.0, 0.0, 0.0, 0.0];
    for direction in [1.0, -1.0] {
        let mut c = mode + direction;
        let mut previous = 1.0;
        while (0.0..=n as f64).contains(&c) {
            let weight = (ln_weight(c) - ln_mode).exp();
            let (dh, dc) = (h(c) - h_mode, c - mode);
            for (sum, value) in sums
                .iter_mut()
                .zip([1.0, dh, dc, dh * dh, dh * dc, dc * dc])
            {
                *sum += weight * value;
            }
            if weight < previous && weight * (1.0 + dh * dh + dc * dc) < 1e-18 * sums[0] {
                break;
            }
            previous = weight;
            c += direction;
        }
    }
    let [total, h1, c1, hh, hc, cc] = sums;
    let (h1, c1) = (h1 / total, c1 / total);
    [
        ln_mode + total.ln(),
        h_mode + h1,
        mode + c1,
        hh / total - h1 * h1,
        hc / total - h1 * c1,
        cc / total - c1 * c1,
    ]
}

/// Saddlepoint approximation of the p-value of the likelihood-ratio
/// statistic `g` of `n` counts against the cell probabilities `probs`.
/// Returns `None` if the saddlepoint can't be found.
///
/// The counts are independent Poisson variables given their total, so the
/// distribution of G given that total follows from the joint cumulant
/// generating function of G and the total (the double saddlepoint
/// approximation of Skovgaard 1987). Unlike the chi-squared approximation,
/// this holds however few counts the cells expect.
fn saddlepoint_g_test_p(g: f64, n: u64, probs: &[f64]) -> Option<f64> {
    if g <= 0.0 {
        return Some(1.0);
    }
    // Cells of equal probability are computed once.
    let mut cells: Vec<(f64, f64)> = Vec::new();
    for &p in probs {
        match cells.iter_mut().find(|(lambda, _)| *lambda == n as f64 * p) {
            Some((_, times)) => *times += 1.0,
            None => cells.push((n as f64 * p, 1.0)),
        }
    }
    // K(theta, eta) and its derivatives: [K, K_t, K_e, K_tt, K_te, K_ee].
    let cgf = |theta: f64, eta: f64| {
        let mut k = [0.0; 6];
        for &(lambda, times) in &cells {
            for (total, part) in k.iter_mut().zip(tilted_cell(lambda, n, theta, eta)) {
                *total += times * part;
            }
        }
        k
    };
    let nf = n as f64;
    // Starting point and reference: theta = 0, with the eta for which the
    // tilted counts add up to n on average (0, but for the counts above n
    // being left out).
    let mut eta_0 = 0.0;
    let mut start = cgf(0.0, eta_0);
    for _ in 0..50 {
        let step = (nf - start[2]) / start[5];
        if step.is_nan() || step.abs() < 1e-15 {
            break;
        }
        eta_0 += step;
        start = cgf(0.0, eta_0);
    }
    let reference = start[0] - eta_0 * nf;
    let variance_of_total = start[5];
    // The saddlepoint of `g` as the `w` and `u` of [`saddlepoint_tail`], or
    // `None` if it can't be found.
    let solve = |g: f64| -> Option<(f64, f64)> {
        // Minimize K(theta, eta) - theta g - eta n, which is convex, by
        // Newton's method with backtracking. K only exists for theta < 1/2.
        let objective = |k: &[f64; 6], theta: f64, eta: f64| k[0] - theta * g - eta * nf;
        let (mut theta, mut eta, mut k) = (0.0, eta_0, start);
        for _ in 0..100 {
            let (gradient_t, gradient_e) = (k[1] - g, k[2] - nf);
            let determinant = k[3] * k[5] - k[4] * k[4];
            if determinant.is_nan() || determinant <= 0.0 {
                return None;
            }
            let step_t = -(k[5] * gradient_t - k[4] * gradient_e) / determinant;
            let step_e = -(k[3] * gradient_e - k[4] * gradient_t) / determinant;
            // Minus twice what the objective still has to lose: the error
            // left in w^2.
            let slope = gradient_t * step_t + gradient_e * step_e;
            let mut stalled = -slope < 1e-10;
            if !stalled {
                let here = objective(&k, theta, eta);
                let mut scale = 1.0;
                loop {
                    let (new_t, new_e) = (theta + scale * step_t, eta + scale * step_e);
                    if new_t < 0.5 - 1e-9 {
                        let new_k = cgf(new_t, new_e);
                        if objective(&new_k, new_t, new_e) <= here + 1e-4 * scale * slope {
                            (theta, eta, k) = (new_t, new_e, new_k);
                            break;
                        }
                    }
                    scale /= 2.0;
                    // No step left to take. Stop here if rounding errors
                    // hide what is left to gain, or at theta = 1/2: the
                    // saddlepoint of a G this large (p < 1e-13) is taken to
                    // be there, which overstates the p-value.
                    if scale < 1e-6 {
                        if -slope < 1e-6 || theta > 0.499_999 {
                            stalled = true;
                            break;
                        }
                        return None;
                    }
                }
            }
            if stalled {
                let determinant = k[3] * k[5] - k[4] * k[4];
                let w = theta.signum()
                    * non_negative(2.0 * (reference - objective(&k, theta, eta))).sqrt();
                let u = theta * (determinant / variance_of_total).sqrt();
                return (w.is_finite() && u.is_finite()).then_some((w, u));
            }
        }
        None
    };
    // Around the middle of the distribution (theta = 0) the approximation
    // is a difference of two unbounded terms, lost to rounding: interpolate
    // across it.
    let middle = start[1];
    let margin = 0.05 * (start[3] - start[4] * start[4] / start[5]).sqrt();
    let upper_tail = |g: f64| solve(g).map(|(w, u)| saddlepoint_tail(w, u));
    if g > middle + margin {
        return upper_tail(g);
    }
    let above = upper_tail(middle + margin)?;
    if g > middle - margin {
        let below = upper_tail(middle - margin)?;
        return Some(below + (above - below) * (g - (middle - margin)) / (2.0 * margin));
    }
    // Below the middle, the p-value is one minus the lower tail, which is
    // less than one minus `above`. Where the approximation says otherwise
    // it has broken down (near the smallest G that the counts allow, they
    // are nothing like continuous): e^(-w^2/2) bounds the lower tail then.
    let Some((w, u)) = solve(g) else {
        return Some(1.0);
    };
    let mut lower_tail = saddlepoint_tail(-w, -u);
    if lower_tail.is_nan() || lower_tail >= 1.0 - above {
        lower_tail = (-0.5 * w * w).exp().min(1.0 - above);
    }
    Some(1.0 - lower_tail)
}

/// Packs bytes into big-endian 32-bit words mapped into (0, 1). At 2^-32
/// resolution these are effectively continuous. Single bytes aren't: tested
/// against a continuous distribution (KS, Anderson-Darling), their
/// discreteness alone fails large samples.
fn to_unit_floats(data: &[u8]) -> Vec<f64> {
    data.as_chunks::<4>()
        .0
        .iter()
        .map(|&c| (u32::from_be_bytes(c) as f64 + 0.5) / 4_294_967_296.0)
        .collect()
}

// ═══════════════════════════════════════════════════════════════════════════════
// 1. FREQUENCY TESTS
// ═══════════════════════════════════════════════════════════════════════════════

/// Test 1: Monobit frequency -- proportion of 1s vs 0s should be ~50%.
pub fn monobit_frequency(data: &[u8]) -> TestResult {
    let name = "Monobit Frequency";
    let bits = to_bits(data);
    let n = bits.len();
    if n < 100 {
        return insufficient(name, 100, n);
    }
    let ones: u64 = bits.iter().map(|&b| b as u64).sum();
    let s = 2 * ones as i64 - n as i64;
    let s_obs = (s as f64).abs() / (n as f64).sqrt();
    // Exact, where NIST has the normal approximation erfc(s_obs / sqrt(2)).
    let p = binomial_two_sided_p(ones, n as u64, 0.5);
    TestResult {
        name: name.to_string(),
        passed: TestResult::pass_from_p(Some(p), 0.01),
        p_value: Some(p),
        statistic: s_obs,
        details: format!("S={s}, n={n}"),
        grade: TestResult::grade_from_p(Some(p)),
    }
}

/// Test 2: Block frequency -- frequency within 128-bit blocks (chi-squared).
pub fn block_frequency(data: &[u8]) -> TestResult {
    let name = "Block Frequency";
    let block_size: usize = 128;
    let bits = to_bits(data);
    let n = bits.len();
    let num_blocks = n / block_size;
    if num_blocks < 10 {
        return insufficient(name, block_size * 10, n);
    }
    let mut chi2 = 0.0;
    for i in 0..num_blocks {
        let start = i * block_size;
        let ones: usize = bits[start..start + block_size]
            .iter()
            .map(|&b| b as usize)
            .sum();
        let proportion = ones as f64 / block_size as f64;
        chi2 += (proportion - 0.5) * (proportion - 0.5);
    }
    chi2 *= 4.0 * block_size as f64;
    let dist = ChiSquared::new(num_blocks as f64).unwrap();
    let p = dist.sf(chi2);
    TestResult {
        name: name.to_string(),
        passed: TestResult::pass_from_p(Some(p), 0.01),
        p_value: Some(p),
        statistic: chi2,
        details: format!("blocks={num_blocks}, M={block_size}"),
        grade: TestResult::grade_from_p(Some(p)),
    }
}

/// Test 3: Byte frequency -- G-test of the byte value distribution (256
/// bins; see [`g_test`]).
pub fn byte_frequency(data: &[u8]) -> TestResult {
    let name = "Byte Frequency";
    let n = data.len();
    if n < 256 {
        return insufficient(name, 256, n);
    }
    let mut hist = [0u64; 256];
    for &b in data {
        hist[b as usize] += 1;
    }
    let expected = n as f64 / 256.0;
    let (g, p) = g_test(&hist, &[1.0 / 256.0; 256]);
    TestResult {
        name: name.to_string(),
        passed: TestResult::pass_from_p(Some(p), 0.01),
        p_value: Some(p),
        statistic: g,
        details: format!("n={n}, expected_per_bin={expected:.1}"),
        grade: TestResult::grade_from_p(Some(p)),
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// 2. RUNS TESTS
// ═══════════════════════════════════════════════════════════════════════════════

/// Test 4: Runs test -- number of uninterrupted runs of 0s or 1s, given how
/// many of each there are (Wald & Wolfowitz 1940).
///
/// The p-value is exact whatever the balance of the bits, which is left to
/// the monobit test. NIST SP 800-22 2.3 has a normal approximation that is
/// only right for balanced bits, and so a frequency pre-test, which fails
/// 6.3e-5 of random data whatever its runs: there is none here.
pub fn runs_test(data: &[u8]) -> TestResult {
    let name = "Runs Test";
    let bits = to_bits(data);
    let n = bits.len();
    if n < 100 {
        return insufficient(name, 100, n);
    }
    let ones: u64 = bits.iter().map(|&b| b as u64).sum();
    let zeros = n as u64 - ones;
    if ones == 0 || zeros == 0 {
        // One run, as there has to be: nothing to test, but only 2^(1-n) of
        // random data is like it.
        return TestResult {
            name: name.to_string(),
            passed: false,
            p_value: Some(0.0),
            statistic: 0.0,
            details: "All bits are equal".to_string(),
            grade: 'F',
        };
    }
    let runs = 1 + bits.windows(2).filter(|pair| pair[0] != pair[1]).count() as u64;
    let nf = n as f64;
    let expected = 2.0 * ones as f64 * zeros as f64 / nf + 1.0;
    let variance = (expected - 1.0) * (expected - 2.0) / (nf - 1.0);
    let z = (runs as f64 - expected) / variance.sqrt();
    let p = at_most_one(2.0 * runs_tail(runs, ones, zeros, runs as f64 >= expected));
    TestResult {
        name: name.to_string(),
        passed: TestResult::pass_from_p(Some(p), 0.01),
        p_value: Some(p),
        statistic: z.abs(),
        details: format!("runs={runs}, expected={expected:.0}"),
        grade: TestResult::grade_from_p(Some(p)),
    }
}

/// Test 5: Longest run of ones -- within 8-bit blocks, G-test against the
/// exact probabilities.
pub fn longest_run_of_ones(data: &[u8]) -> TestResult {
    let name = "Longest Run of Ones";
    let bits = to_bits(data);
    let n = bits.len();
    if n < 128 {
        return insufficient(name, 128, n);
    }
    let block_size = 8;
    let num_blocks = n / block_size;

    let mut observed = [0u64; 4]; // NIST bins for M=8: {≤1, 2, 3, ≥4}
    for i in 0..num_blocks {
        let start = i * block_size;
        let block = &bits[start..start + block_size];
        let mut max_run = 0u32;
        let mut current_run = 0u32;
        for &bit in block {
            if bit == 1 {
                current_run += 1;
                if current_run > max_run {
                    max_run = current_run;
                }
            } else {
                current_run = 0;
            }
        }
        match max_run {
            0 | 1 => observed[0] += 1,
            2 => observed[1] += 1,
            3 => observed[2] += 1,
            _ => observed[3] += 1,
        }
    }

    // Exact: how many of the 256 byte values are in each bin.
    let probs = [55.0 / 256.0, 94.0 / 256.0, 59.0 / 256.0, 48.0 / 256.0];
    // G-test rather than NIST's Pearson chi-squared (see `g_test`), and
    // exact for up to 206 blocks.
    let (g, p) = g_test(&observed, &probs);
    TestResult {
        name: name.to_string(),
        passed: TestResult::pass_from_p(Some(p), 0.01),
        p_value: Some(p),
        statistic: g,
        details: format!("blocks={num_blocks}, M={block_size}"),
        grade: TestResult::grade_from_p(Some(p)),
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// 3. SERIAL TESTS
// ═══════════════════════════════════════════════════════════════════════════════

/// How many times each `m`-bit pattern occurs in `bits`, overlapping and
/// wrapping around the end, so that there are as many occurrences as bits.
/// Indexed by the pattern, its first bit highest.
fn pattern_counts(bits: &[u8], m: usize) -> Vec<u64> {
    let mut counts = vec![0u64; 1 << m];
    // Start from the last m - 1 bits, for the patterns that wrap around.
    let mut pattern = bits[bits.len() - (m - 1)..]
        .iter()
        .fold(0, |pattern, &bit| (pattern << 1) | bit as usize);
    for &bit in bits {
        pattern = ((pattern << 1) | bit as usize) & (counts.len() - 1);
        counts[pattern] += 1;
    }
    counts
}

/// For each 3-bit context (the index): how many times it occurs in `bits`
/// (as [`pattern_counts`] counts), and how many more times a one follows it
/// than a zero.
fn next_bit_counts(bits: &[u8]) -> [(f64, f64); 8] {
    let counts = pattern_counts(bits, 4);
    std::array::from_fn(|context| {
        let (zeros, ones) = (counts[2 * context] as f64, counts[2 * context + 1] as f64);
        (zeros + ones, ones - zeros)
    })
}

/// Test 6: Serial test -- whether the bit that follows each 3-bit context is
/// as often a one as a zero (chi-squared, 8 degrees of freedom), and as
/// often after the context as after its last two bits alone (4 degrees of
/// freedom). The two p-values are Bonferroni-combined.
///
/// These are the two statistics of NIST SP 800-22 2.11 for m = 4, but for
/// what they are divided by. NIST's first is the sum of d^2 / (n / 8), d
/// being the excess of ones over zeros after a context and n / 8 how often
/// a context is expected. This divides by how often it occurs, which is the
/// variance of d given the data's contexts, and likewise in the second.
/// NIST's statistics explode on a long run: they gave p < 1e-7 220 times
/// too often for 13 bytes.
pub fn serial_test(data: &[u8]) -> TestResult {
    let name = "Serial Test";
    let bits = to_bits(data);
    let n = bits.len();
    if n < 100 {
        return insufficient(name, 100, n);
    }

    let contexts = next_bit_counts(&bits);
    let delta1: f64 = contexts
        .iter()
        .filter(|(count, _)| *count > 0.0)
        .map(|(count, excess)| excess * excess / count)
        .sum();
    // The contexts 0v and 1v, for each two bits v: do they differ in what
    // follows them?
    let delta2: f64 = (0..4)
        .map(|v| (contexts[v], contexts[4 + v]))
        .filter(|((count0, _), (count1, _))| *count0 > 0.0 && *count1 > 0.0)
        .map(|((count0, excess0), (count1, excess1))| {
            (excess0 * count1 - excess1 * count0).powi(2) / (count0 * count1 * (count0 + count1))
        })
        .sum();
    let p1 = ChiSquared::new(8.0).unwrap().sf(delta1);
    let p2 = ChiSquared::new(4.0).unwrap().sf(delta2);
    let p = bonferroni(smaller_p(p1, p2), 2);
    TestResult {
        name: name.to_string(),
        passed: TestResult::pass_from_p(Some(p), 0.01),
        p_value: Some(p),
        statistic: delta1,
        details: format!("m=4, n_bits={n}, p1={p1:.4}, p2={p2:.4}"),
        grade: TestResult::grade_from_p(Some(p)),
    }
}

/// Test 7: Approximate entropy -- compare m and m+1 bit pattern frequencies
/// (m=3).
///
/// NIST's statistic 2 n (ln 2 - ApEn) is the likelihood-ratio statistic for
/// the bit that follows each 3-bit context being as often a one as a zero:
/// the sum over the contexts of the G statistic of the two counts. Each is
/// divided by Williams' correction 1 + 1 / (2 count), without which the sum
/// is 4 / n too large.
pub fn approximate_entropy(data: &[u8]) -> TestResult {
    let name = "Approximate Entropy";
    let bits = to_bits(data);
    let n = bits.len();
    // The chi-squared approximation needs ~25 bits per 4-bit pattern: 1.2%
    // of random 32-byte inputs failed.
    if n < 400 {
        return insufficient(name, 400, n);
    }

    let (mut g, mut corrected) = (0.0, 0.0);
    for (count, excess) in next_bit_counts(&bits) {
        if count > 0.0 {
            let part: f64 = [(count - excess) / 2.0, (count + excess) / 2.0]
                .iter()
                .filter(|&&bit_count| bit_count > 0.0)
                .map(|&bit_count| 2.0 * bit_count * (2.0 * bit_count / count).ln())
                .sum();
            g += part;
            corrected += part / (1.0 + 0.5 / count);
        }
    }
    // In bits: 1 for random data.
    let apen = 1.0 - g / (2.0 * n as f64 * 2.0_f64.ln());
    let p = ChiSquared::new(8.0).unwrap().sf(corrected);
    TestResult {
        name: name.to_string(),
        passed: TestResult::pass_from_p(Some(p), 0.01),
        p_value: Some(p),
        statistic: corrected,
        details: format!("ApEn={apen:.6}, m=3"),
        grade: TestResult::grade_from_p(Some(p)),
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// 4. SPECTRAL TESTS
// ═══════════════════════════════════════════════════════════════════════════════

/// Test 8: DFT spectral -- detect periodic features via FFT.
pub fn dft_spectral(data: &[u8]) -> TestResult {
    let name = "DFT Spectral";
    let bits = to_bits(data);
    let n = bits.len();
    if n < 64 {
        return insufficient(name, 64, n);
    }

    let mut buffer: Vec<Complex<f64>> = bits
        .iter()
        .map(|&b| Complex {
            re: if b == 1 { 1.0 } else { -1.0 },
            im: 0.0,
        })
        .collect();

    let mut planner = FftPlanner::new();
    let fft = planner.plan_fft_forward(n);
    fft.process(&mut buffer);

    let half = n / 2;
    let magnitudes: Vec<f64> = buffer[..half].iter().map(|c| c.norm()).collect();

    let threshold = (2.995732274 * n as f64).sqrt();
    let n0 = 0.95 * half as f64;
    let n1 = magnitudes.iter().filter(|&&m| m < threshold).count() as f64;
    // Variance n * 0.95 * 0.05 / 3.8 (Pareschi, Rovatti & Setti 2012). With
    // NIST's / 4, d has a standard deviation of 1.027 instead of 1.
    let sd = (n as f64 * 0.95 * 0.05 / 3.8).sqrt();
    let d = (n1 - n0) / sd;
    // Continuity correction: n1 is a count, and on small inputs a coarse
    // one (sd < 4 below 160 bytes). Without it the failure rate on random
    // data swings between 0.3% and 2.2% from one input size to the next.
    let p = two_sided_p(non_negative((n1 - n0).abs() - 0.5) / sd);
    TestResult {
        name: name.to_string(),
        passed: TestResult::pass_from_p(Some(p), 0.01),
        p_value: Some(p),
        statistic: d,
        details: format!("peaks_below_threshold={}/{half}", n1 as u64),
        grade: TestResult::grade_from_p(Some(p)),
    }
}

/// The trigamma function, the derivative of digamma, for x > 0.
fn trigamma(mut x: f64) -> f64 {
    let mut sum = 0.0;
    while x < 8.0 {
        sum += 1.0 / (x * x);
        x += 1.0;
    }
    // Asymptotic series: 1/x + 1/2x^2 + 1/6x^3 - 1/30x^5 + 1/42x^7 - ...
    let y = 1.0 / (x * x);
    sum + 1.0 / x
        + y / 2.0
        + y / x
            * (1.0 / 6.0 - y * (1.0 / 30.0 - y * (1.0 / 42.0 - y * (1.0 / 30.0 - y * 5.0 / 66.0))))
}

/// Two-sided p-value of the spectral flatness of `bins` periodogram
/// ordinates of white noise, given its logarithm, and how many standard
/// deviations that is from its mean.
///
/// The ordinates of Gaussian white noise are independent and exponentially
/// distributed, so their shares of their sum are Dirichlet, and the sum T
/// of the logarithms of the shares has the cumulant generating function
/// K(s) = bins ln Gamma(1 + s) + ln Gamma(bins) - ln Gamma(bins (1 + s)).
/// The flatness is e^(T / bins) bins, and the tail probabilities of T
/// follow by saddlepoint approximation. (For bytes, which aren't Gaussian,
/// this is a very good approximation.)
fn flatness_p(ln_flatness: f64, bins: f64) -> (f64, f64) {
    let total = bins * (ln_flatness - bins.ln());
    let mean = bins * (digamma(1.0) - digamma(bins));
    let variance = bins * trigamma(1.0) - bins * bins * trigamma(bins);
    let z = (total - mean) / variance.sqrt();
    if z.abs() < 0.02 {
        // Near the mean both tails are a half, and their approximation is
        // lost to rounding.
        return (1.0, z);
    }
    // Solve K'(s) = T for t = 1 + s > 0: K'(s) / bins = digamma(t) -
    // digamma(bins t) increases with t, from minus infinity to -ln(bins) (a
    // flatness of one). Newton's method on ln(t), kept inside a bracket.
    let target = ln_flatness - bins.ln();
    let (mut low, mut high) = (-40.0f64, 40.0f64);
    let mut ln_t = 0.0f64;
    for _ in 0..200 {
        let t = ln_t.exp();
        let excess = digamma(t) - digamma(bins * t) - target;
        if excess.abs() < 1e-14 * target.abs() || high - low < 1e-13 {
            break;
        }
        if excess > 0.0 {
            high = ln_t;
        } else {
            low = ln_t;
        }
        let slope = t * (trigamma(t) - bins * trigamma(bins * t));
        let newton = ln_t - excess / slope;
        ln_t = if newton > low && newton < high {
            newton
        } else {
            (low + high) / 2.0
        };
    }
    let t = ln_t.exp();
    let s = t - 1.0;
    let cgf = bins * ln_gamma(t) + ln_gamma(bins) - ln_gamma(bins * t);
    let curvature = bins * trigamma(t) - bins * bins * trigamma(bins * t);
    // The tail on T's side of the mean, doubled.
    let w = non_negative(2.0 * (s * total - cgf)).sqrt();
    let u = s.abs() * non_negative(curvature).sqrt();
    (at_most_one(2.0 * saddlepoint_tail(w, u)), z)
}

/// The least that a periodogram ordinate counts as in the spectral
/// flatness, which an ordinate of zero would make zero.
///
/// At a quarter of the sampling frequency the Fourier sum of bytes is two
/// sums of differences of bytes, both of which are zero in 2.3e-7 of random
/// 256-byte inputs. A sum that is zero is one that lies within half a unit
/// of zero both ways, and this is the ordinate whose logarithm is the mean
/// one over that square: e^(ln 2 - 3 + pi / 2) / 4.
const ZERO_POWER: f64 = 0.1198;

/// Test 9: Spectral flatness -- geometric/arithmetic mean ratio of the power
/// spectrum.
///
/// For white noise the periodogram is exponentially distributed, so the
/// flatness converges to e^-gamma ~ 0.5615 (not 1.0). The p-value is
/// two-sided, from the flatness' own distribution (see [`flatness_p`]):
/// ln(flatness) is too skewed for a z-test (by -2.7 / sqrt(bins)), which
/// gave p < 1e-6 thirteen times too often for 256 bytes.
pub fn spectral_flatness(data: &[u8]) -> TestResult {
    let name = "Spectral Flatness";
    let n = data.len();
    if n < 256 {
        return insufficient(name, 256, n);
    }

    let mean_val: f64 = data.iter().map(|&b| b as f64).sum::<f64>() / n as f64;
    let mut buffer: Vec<Complex<f64>> = data
        .iter()
        .map(|&b| Complex {
            re: b as f64 - mean_val,
            im: 0.0,
        })
        .collect();

    let mut planner = FftPlanner::new();
    let fft = planner.plan_fft_forward(n);
    fft.process(&mut buffer);

    // Bins 1..n/2 (exclusive): DC is zero after mean removal, Nyquist is
    // real-only.
    let half = n.div_ceil(2);
    let power: Vec<f64> = buffer[1..half]
        .iter()
        .map(|c| c.norm_sqr().max(ZERO_POWER))
        .collect();
    let k = power.len() as f64;

    let log_mean: f64 = power.iter().map(|&p| p.ln()).sum::<f64>() / k;
    let arith_mean: f64 = power.iter().sum::<f64>() / k;
    let ln_flatness = log_mean - arith_mean.ln();
    let flatness = ln_flatness.exp();

    let (p, z) = flatness_p(ln_flatness, k);
    from_p(
        name,
        p,
        flatness,
        format!("flatness={flatness:.4} (white noise ~0.5615), z={z:.3}"),
    )
}

// ═══════════════════════════════════════════════════════════════════════════════
// 5. ENTROPY TESTS
// ═══════════════════════════════════════════════════════════════════════════════

/// Test 10: Shannon entropy -- bits per byte (max 8.0).
pub fn shannon_entropy(data: &[u8]) -> TestResult {
    let name = "Shannon Entropy";
    let n = data.len();
    // n bytes have at most log2(n) bits of empirical entropy per byte, so
    // random data can't reach the threshold below ~200 bytes.
    if n < 256 {
        return insufficient(name, 256, n);
    }
    let mut hist = [0u64; 256];
    for &b in data {
        hist[b as usize] += 1;
    }
    let mut h = 0.0;
    for &c in &hist {
        if c > 0 {
            let p = c as f64 / n as f64;
            h -= p * p.log2();
        }
    }
    let ratio = h / 8.0;
    let grade = if ratio > 0.95 {
        'A'
    } else if ratio > 0.85 {
        'B'
    } else if ratio > 0.7 {
        'C'
    } else if ratio > 0.5 {
        'D'
    } else {
        'F'
    };
    TestResult {
        name: name.to_string(),
        passed: ratio > 0.85,
        p_value: None,
        statistic: h,
        details: format!("{h:.4} / 8.0 bits ({:.1}%)", ratio * 100.0),
        grade,
    }
}

/// The least data that [`min_entropy`] takes. Having no p-value to say how
/// unlikely a failure is, the test must all but never fail random data, and
/// the most common byte value is over-represented in small samples: 14% of
/// random 256-byte inputs failed, and 1 in 3,500,000 of 1000 bytes (21 of
/// one value, where 4 are expected). From 1536 bytes it takes 32 or more
/// where 6 are expected, and fewer than 1 random input in 10^10 fails.
const MIN_ENTROPY_BYTES: usize = 1536;

/// Test 11: Min-entropy (NIST SP 800-90B): -log2(p_max).
pub fn min_entropy(data: &[u8]) -> TestResult {
    let name = "Min-Entropy";
    let n = data.len();
    if n < MIN_ENTROPY_BYTES {
        return insufficient(name, MIN_ENTROPY_BYTES, n);
    }
    let mut hist = [0u64; 256];
    for &b in data {
        hist[b as usize] += 1;
    }
    let p_max = *hist.iter().max().unwrap() as f64 / n as f64;
    let h_min = -(p_max + 1e-15).log2();
    let ratio = h_min / 8.0;
    let grade = if ratio > 0.9 {
        'A'
    } else if ratio > 0.75 {
        'B'
    } else if ratio > 0.5 {
        'C'
    } else if ratio > 0.25 {
        'D'
    } else {
        'F'
    };
    TestResult {
        name: name.to_string(),
        passed: ratio > 0.7,
        p_value: None,
        statistic: h_min,
        details: format!("{h_min:.4} / 8.0 bits ({:.1}%)", ratio * 100.0),
        grade,
    }
}

/// The least data that [`permutation_entropy`] takes. Having no p-value to
/// say how unlikely a failure is, the test must all but never fail random
/// data, and a few dozen windows can't fill the 24 patterns evenly: 38% of
/// random 32-byte inputs failed, and 1 in 800,000 of 100 bytes. Every 20
/// bytes more make a failure about 40 times rarer (measured up to 160
/// bytes), which extrapolates to fewer than 1 random input in 10^12 from
/// 200 bytes. (Strictly, those rates are of inputs one byte shorter, and
/// so upper bounds.)
const PERMUTATION_ENTROPY_BYTES: usize = 200;

/// Test 12: Permutation entropy -- complexity of ordinal patterns (order=4).
pub fn permutation_entropy(data: &[u8]) -> TestResult {
    let name = "Permutation Entropy";
    let order = 4usize;
    let n = data.len();
    if n < PERMUTATION_ENTROPY_BYTES {
        return insufficient(name, PERMUTATION_ENTROPY_BYTES, n);
    }
    let arr: Vec<f64> = data.iter().map(|&b| b as f64).collect();

    let mut patterns: HashMap<Vec<usize>, u64> = HashMap::new();
    for window in arr.windows(order) {
        let mut indices: Vec<usize> = (0..order).collect();
        indices.sort_by(|&a, &b| {
            window[a]
                .partial_cmp(&window[b])
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(a.cmp(&b))
        });
        *patterns.entry(indices).or_insert(0) += 1;
    }

    let total: u64 = patterns.values().sum();
    let mut h = 0.0;
    for &c in patterns.values() {
        let p = c as f64 / total as f64;
        h -= p * p.log2();
    }
    // factorial(4) = 24
    let h_max = 24.0_f64.log2();
    let normalized = if h_max > 0.0 { h / h_max } else { 0.0 };
    let grade = if normalized > 0.95 {
        'A'
    } else if normalized > 0.85 {
        'B'
    } else if normalized > 0.7 {
        'C'
    } else if normalized > 0.5 {
        'D'
    } else {
        'F'
    };
    TestResult {
        name: name.to_string(),
        passed: normalized > 0.85,
        p_value: None,
        statistic: normalized,
        details: format!("PE={h:.4}/{h_max:.4} = {normalized:.4}"),
        grade,
    }
}

/// Test 13: Compression ratio -- zlib compression ratio (random ~ 1.0+).
pub fn compression_ratio(data: &[u8]) -> TestResult {
    let name = "Compression Ratio";
    let n = data.len();
    if n < 32 {
        return insufficient(name, 32, n);
    }
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    if encoder.write_all(data).is_err() {
        return TestResult {
            name: name.to_string(),
            passed: false,
            p_value: None,
            statistic: 0.0,
            details: "zlib write failed".to_string(),
            grade: 'F',
        };
    }
    let compressed = match encoder.finish() {
        Ok(c) => c,
        Err(_) => {
            return TestResult {
                name: name.to_string(),
                passed: false,
                p_value: None,
                statistic: 0.0,
                details: "zlib finish failed".to_string(),
                grade: 'F',
            };
        }
    };
    let ratio = compressed.len() as f64 / n as f64;
    let grade = if ratio > 0.95 {
        'A'
    } else if ratio > 0.85 {
        'B'
    } else if ratio > 0.7 {
        'C'
    } else if ratio > 0.5 {
        'D'
    } else {
        'F'
    };
    TestResult {
        name: name.to_string(),
        passed: ratio > 0.85,
        p_value: None,
        statistic: ratio,
        details: format!("{}/{n} = {ratio:.4}", compressed.len()),
        grade,
    }
}

/// Test 14: Kolmogorov complexity -- zlib compression ratio at level 9. The
/// details also give the spread between levels 1 and 9.
pub fn kolmogorov_complexity(data: &[u8]) -> TestResult {
    let name = "Kolmogorov Complexity";
    let n = data.len();
    if n < 32 {
        return insufficient(name, 32, n);
    }

    let compress_at = |level: u32| -> Option<usize> {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::new(level));
        encoder.write_all(data).ok()?;
        Some(encoder.finish().ok()?.len())
    };

    let (c1, c9) = match (compress_at(1), compress_at(9)) {
        (Some(a), Some(b)) => (a, b),
        _ => {
            return TestResult {
                name: name.to_string(),
                passed: false,
                p_value: None,
                statistic: 0.0,
                details: "zlib compression failed".to_string(),
                grade: 'F',
            };
        }
    };
    let complexity = c9 as f64 / n as f64;
    let spread = (c1 as f64 - c9 as f64) / n as f64;
    let grade = if complexity > 0.95 {
        'A'
    } else if complexity > 0.85 {
        'B'
    } else if complexity > 0.7 {
        'C'
    } else if complexity > 0.5 {
        'D'
    } else {
        'F'
    };
    TestResult {
        name: name.to_string(),
        passed: complexity > 0.85,
        p_value: None,
        statistic: complexity,
        details: format!("K~={complexity:.4}, spread={spread:.4}"),
        grade,
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// 6. CORRELATION TESTS
// ═══════════════════════════════════════════════════════════════════════════════

/// Test 15: Autocorrelation -- portmanteau test of the partial
/// autocorrelations at byte lags 1..=min(50, n/100) (Monti 1994): the sum of
/// their squares, each standardized, is chi-squared.
///
/// Unlike the plain autocorrelations, which the Ljung-Box test sums, the
/// partial ones of random data are independent of each other to a very good
/// approximation. With one lag per 100 bytes the Ljung-Box statistic has a
/// heavier tail than chi-squared: p < 1e-6 came up 3.5 times too often.
pub fn autocorrelation(data: &[u8]) -> TestResult {
    let name = "Autocorrelation";
    let n = data.len();
    if n < 500 {
        return insufficient(name, 500, n);
    }
    let max_lag = (n / 100).min(50);
    let arr: Vec<f64> = data.iter().map(|&b| b as f64).collect();
    let mean: f64 = arr.iter().sum::<f64>() / n as f64;
    let denom: f64 = arr.iter().map(|x| (x - mean) * (x - mean)).sum();
    if denom < 1e-10 {
        return TestResult {
            name: name.to_string(),
            passed: false,
            p_value: None,
            statistic: 1.0,
            details: "Zero variance".to_string(),
            grade: 'F',
        };
    }
    let nf = n as f64;
    // Autocorrelations r[1..=max_lag], and from them the partial ones by
    // the Durbin-Levinson recursion: `ar` holds the coefficients of the
    // best linear prediction of a byte from the k - 1 before it.
    let mut r = vec![1.0; max_lag + 1];
    for (lag, r) in r.iter_mut().enumerate().skip(1) {
        let sum: f64 = (0..n - lag)
            .map(|i| (arr[i] - mean) * (arr[i + lag] - mean))
            .sum();
        *r = sum / denom;
    }
    let max_corr = r[1..].iter().fold(0.0f64, |max, r| max.max(r.abs()));
    let mut ar = vec![0.0; max_lag + 1];
    let mut q = 0.0;
    for k in 1..=max_lag {
        let explained: f64 = (1..k).map(|j| ar[j] * r[k - j]).sum();
        let unexplained: f64 = 1.0 - (1..k).map(|j| ar[j] * r[j]).sum::<f64>();
        // Data that the shorter lags predict exactly leaves nothing to
        // explain: as far from random as it gets.
        let partial = if unexplained > 1e-12 {
            (r[k] - explained) / unexplained
        } else {
            1.0
        };
        let previous = ar.clone();
        for j in 1..k {
            ar[j] = previous[j] - partial * previous[k - j];
        }
        ar[k] = partial;
        // For random data the partial autocorrelation at lag k has mean
        // -1/n (k odd) or -2/n (k even), the sample mean having been
        // subtracted, and variance (n - k) / (n (n + 2)).
        let expected = if k % 2 == 1 { -1.0 } else { -2.0 } / nf;
        q += (partial - expected).powi(2) * nf * (nf + 2.0) / (nf - k as f64);
    }
    let p = ChiSquared::new(max_lag as f64).unwrap().sf(q);
    from_p(
        name,
        p,
        max_corr,
        format!("Q={q:.2} (partial autocorrelations), lags={max_lag}, max|r|={max_corr:.4}"),
    )
}

/// Test 16: Serial correlation -- correlation of each byte with the next,
/// both as normal scores (see [`normal_scores`]).
pub fn serial_correlation(data: &[u8]) -> TestResult {
    let name = "Serial Correlation";
    let n = data.len();
    if n < 20 {
        return insufficient(name, 20, n);
    }
    let scores = normal_scores();
    let arr: Vec<f64> = data.iter().map(|&b| scores[b as usize]).collect();
    let mean: f64 = arr.iter().sum::<f64>() / n as f64;
    let var: f64 = arr.iter().map(|x| (x - mean) * (x - mean)).sum::<f64>() / n as f64;
    if var < 1e-10 {
        return TestResult {
            name: name.to_string(),
            passed: false,
            p_value: None,
            statistic: 1.0,
            details: "Zero variance".to_string(),
            grade: 'F',
        };
    }
    let mut sum = 0.0;
    for i in 0..n - 1 {
        sum += (arr[i] - mean) * (arr[i + 1] - mean);
    }
    let r = sum / ((n - 1) as f64 * var);
    // The correlation as a share of the sum of squares, which lies between
    // -1 and 1. For values in random order its mean is -1 / n and its
    // variance (n - 2)^2 / (n^2 (n - 1)) (Moran 1948). It is taken to have
    // the beta distribution on (-1, 1) with those, which for normal values
    // is very nearly its own.
    let nf = n as f64;
    let share = r * (nf - 1.0) / nf;
    let (expected, variance) = (-1.0 / nf, (nf - 2.0).powi(2) / (nf * nf * (nf - 1.0)));
    let z = (share - expected) / variance.sqrt();
    let scale = (1.0 - expected * expected) / variance - 1.0;
    let (a, b) = (
        scale * (1.0 + expected) / 2.0,
        scale * (1.0 - expected) / 2.0,
    );
    let position = ((1.0 + share) / 2.0).clamp(0.0, 1.0);
    // Twice the smaller of the two tails.
    let tail = smaller_p(beta_reg(a, b, position), beta_reg(b, a, 1.0 - position));
    let p = at_most_one(2.0 * tail);
    TestResult {
        name: name.to_string(),
        passed: TestResult::pass_from_p(Some(p), 0.01),
        p_value: Some(p),
        statistic: r.abs(),
        details: format!("r={r:.6}, z={z:.4}"),
        grade: TestResult::grade_from_p(Some(p)),
    }
}

/// Test 17: Lag-N correlation -- correlation at lags [1, 2, 4, 8, 16, 32].
///
/// Each lag's correlation is z-tested; the smallest p-value is Sidak-corrected
/// for the number of lags.
pub fn lag_n_correlation(data: &[u8]) -> TestResult {
    let name = "Lag-N Correlation";
    let lags: &[usize] = &[1, 2, 4, 8, 16, 32];
    let n = data.len();
    let max_lag = *lags.iter().max().unwrap();
    if n < 10 * max_lag {
        return insufficient(name, 10 * max_lag, n);
    }
    let arr: Vec<f64> = data.iter().map(|&b| b as f64).collect();
    let mean: f64 = arr.iter().sum::<f64>() / n as f64;
    let denom: f64 = arr.iter().map(|x| (x - mean) * (x - mean)).sum();
    if denom < 1e-10 {
        return TestResult {
            name: name.to_string(),
            passed: false,
            p_value: None,
            statistic: 1.0,
            details: "Zero variance".to_string(),
            grade: 'F',
        };
    }
    let nf = n as f64;
    let mut max_corr = 0.0f64;
    let mut min_p = 1.0f64;
    let mut details_parts = Vec::new();
    for &lag in lags {
        let sum: f64 = (0..n - lag)
            .map(|i| (arr[i] - mean) * (arr[i + lag] - mean))
            .sum();
        let r = sum / denom;
        // Var(r_k) ~ (n - k) / (n (n + 2)) under independence.
        let z = r / ((nf - lag as f64) / (nf * (nf + 2.0))).sqrt();
        min_p = smaller_p(min_p, two_sided_p(z));
        max_corr = max_corr.max(r.abs());
        details_parts.push(format!("lag{lag}={r:.4}"));
    }
    // Sidak correction: 1 - (1 - p)^k, computed without cancellation.
    let p = -((lags.len() as f64) * (-min_p).ln_1p()).exp_m1();
    from_p(name, p, max_corr, details_parts.join(", "))
}

/// The normal score of each byte value: the standard normal quantile of
/// (value + 1/2) / 256.
///
/// The correlation tests go by scores because the distribution of a
/// correlation coefficient is only known for normal data. That of uniform
/// bytes differs from it in the tails while there are few of them: with 50
/// pairs of bytes, Student's t gave p < 1e-6 1.6 times too often.
fn normal_scores() -> &'static [f64; 256] {
    static SCORES: std::sync::OnceLock<[f64; 256]> = std::sync::OnceLock::new();
    SCORES.get_or_init(|| {
        let normal = Normal::standard();
        std::array::from_fn(|value| normal.inverse_cdf((value as f64 + 0.5) / 256.0))
    })
}

/// Test 18: Cross-correlation -- even vs odd byte independence. Pearson r of
/// the bytes' normal scores (see [`normal_scores`] and [`correlation_p`]).
pub fn cross_correlation(data: &[u8]) -> TestResult {
    let name = "Cross-Correlation";
    let n = data.len();
    if n < 100 {
        return insufficient(name, 100, n);
    }
    let scores = normal_scores();
    let even: Vec<f64> = data
        .iter()
        .step_by(2)
        .map(|&b| scores[b as usize])
        .collect();
    let odd: Vec<f64> = data
        .iter()
        .skip(1)
        .step_by(2)
        .map(|&b| scores[b as usize])
        .collect();
    let min_len = even.len().min(odd.len());
    if min_len < 2 {
        return insufficient(name, 100, n);
    }
    let even = &even[..min_len];
    let odd = &odd[..min_len];

    let mean_e: f64 = even.iter().sum::<f64>() / min_len as f64;
    let mean_o: f64 = odd.iter().sum::<f64>() / min_len as f64;
    let mut cov = 0.0;
    // Sums of squares and of fourth powers of each half's deviations.
    let (mut var_e, mut var_o, mut fourth_e, mut fourth_o) = (0.0, 0.0, 0.0, 0.0);
    for i in 0..min_len {
        let de = even[i] - mean_e;
        let do_ = odd[i] - mean_o;
        cov += de * do_;
        var_e += de * de;
        var_o += do_ * do_;
        fourth_e += de.powi(4);
        fourth_o += do_.powi(4);
    }
    let denom = (var_e * var_o).sqrt();
    if denom < 1e-10 {
        return TestResult {
            name: name.to_string(),
            passed: false,
            p_value: None,
            statistic: 0.0,
            details: "Zero variance in one or both halves".to_string(),
            grade: 'F',
        };
    }
    let r = cov / denom;
    let p = correlation_p(r, min_len as f64, [var_e, var_o], [fourth_e, fourth_o]);
    TestResult {
        name: name.to_string(),
        passed: TestResult::pass_from_p(Some(p), 0.01),
        p_value: Some(p),
        statistic: r.abs(),
        details: format!("r={r:.6} (even vs odd bytes)"),
        grade: TestResult::grade_from_p(Some(p)),
    }
}

/// Two-sided p-value of the correlation coefficient `r` of `n` pairs of
/// independent values, given each side's sums of squares and of fourth
/// powers of its deviations from its mean (Pitman 1937).
///
/// Over every way of pairing the two sides' values, which are equally
/// likely if the sides are independent, r^2 has mean 1 / (n - 1) and a
/// second moment that depends on their kurtosis (see
/// [`pairing_fourth_moment`]). r^2 is taken to have the beta distribution
/// with those two moments, which for normal data is Student's t with n - 2
/// degrees of freedom. For flatter data on both sides, r has heavier tails.
fn correlation_p(r: f64, n: f64, squares: [f64; 2], fourths: [f64; 2]) -> f64 {
    let second = 1.0 / (n - 1.0);
    let fourth = pairing_fourth_moment(n, squares, fourths);
    // Beta(a, b) with mean `second` and second moment `fourth`.
    let sum = (second - fourth) / (fourth - second * second);
    let (a, b) = (second * sum, (1.0 - second) * sum);
    if !(a > 0.0 && b > 0.0 && a.is_finite() && b.is_finite()) {
        // Not with moments that data can have: Student's t, just in case.
        let df = n - 2.0;
        let t = r * (df / (1.0 - r * r).max(1e-15)).sqrt();
        return at_most_one(2.0 * StudentsT::new(0.0, 1.0, df).unwrap().sf(t.abs()));
    }
    // P(r^2 >= observed) = I(1 - r^2; b, a).
    beta_reg(b, a, ((1.0 - r) * (1.0 + r)).clamp(0.0, 1.0))
}

/// The mean of r^4 over every way of pairing two sets of `n` values, r
/// being the correlation coefficient of the pairs, given each set's sums of
/// squares and of fourth powers of its deviations from its mean (Pitman
/// 1937). It is 3 / (n^2 - 1) for normal data.
fn pairing_fourth_moment(n: f64, squares: [f64; 2], fourths: [f64; 2]) -> f64 {
    // k4 / k2^2, from each set's k-statistics.
    let [g_x, g_y] = [0, 1].map(|set| {
        let (m2, m4) = (squares[set] / n, fourths[set] / n);
        let k2 = n * m2 / (n - 1.0);
        let k4 = n * n * ((n + 1.0) * m4 - 3.0 * (n - 1.0) * m2 * m2)
            / ((n - 1.0) * (n - 2.0) * (n - 3.0));
        k4 / (k2 * k2)
    });
    3.0 / (n * n - 1.0) + (n - 2.0) * (n - 3.0) / (n * (n + 1.0) * (n - 1.0).powi(3)) * g_x * g_y
}

// ═══════════════════════════════════════════════════════════════════════════════
// 7. DISTRIBUTION TESTS
// ═══════════════════════════════════════════════════════════════════════════════

/// Survival function of the Kolmogorov distribution, P(K > lambda).
fn kolmogorov_sf(lambda: f64) -> f64 {
    if lambda <= 0.0 {
        return 1.0;
    }
    if lambda < 1.18 {
        // P(K <= l) = sqrt(2 pi)/l * sum exp(-(2k-1)^2 pi^2 / (8 l^2))
        let y = (-PI * PI / (8.0 * lambda * lambda)).exp();
        let cdf = (2.0 * PI).sqrt() / lambda * (y + y.powi(9) + y.powi(25) + y.powi(49));
        (1.0 - cdf).clamp(0.0, 1.0)
    } else {
        // P(K > l) = 2 sum (-1)^(k-1) exp(-2 k^2 l^2)
        let x = (-2.0 * lambda * lambda).exp();
        (2.0 * (x - x.powi(4) + x.powi(9) - x.powi(16))).clamp(0.0, 1.0)
    }
}

/// Test 19: Kolmogorov-Smirnov test of 32-bit words against the uniform
/// distribution (words rather than bytes: see `to_unit_floats`).
pub fn ks_test(data: &[u8]) -> TestResult {
    let name = "Kolmogorov-Smirnov";
    let mut values = to_unit_floats(data);
    let n = values.len();
    if n < 50 {
        return insufficient(name, 200, data.len());
    }
    values.sort_by(|a, b| a.total_cmp(b));

    let nf = n as f64;
    let d_max = values
        .iter()
        .enumerate()
        .map(|(i, &x)| ((i + 1) as f64 / nf - x).max(x - i as f64 / nf))
        .fold(0.0f64, f64::max);

    // Stephens' small-sample correction.
    let sqrt_n = nf.sqrt();
    let lambda = (sqrt_n + 0.12 + 0.11 / sqrt_n) * d_max;
    from_p(
        name,
        kolmogorov_sf(lambda),
        d_max,
        format!("D={d_max:.6}, n={n} words"),
    )
}

/// Upper tail P(A^2 > z) of the asymptotic distribution of the
/// Anderson-Darling statistic for a fully specified distribution.
///
/// Below z = 8 this is the fit of Marsaglia & Marsaglia (2004), which falls
/// off far too fast beyond z ~ 9 (2x too small at z = 10, 88x at z = 12).
/// From z = 8 it is the tail of the limiting distribution
/// sum_j Z_j^2 / (j (j + 1)), which is sqrt(3 / (pi z)) e^-z, with an
/// empirical 1/z correction: within 0.3% of the exact value.
fn anderson_darling_sf(z: f64) -> f64 {
    if z <= 0.0 {
        1.0
    } else if z >= 8.0 {
        (3.0 / (PI * z)).sqrt() * (-z).exp() * (1.0 - 0.16 / z)
    } else if z < 2.0 {
        let cdf = (-1.2337141 / z).exp() / z.sqrt()
            * (2.00012
                + (0.247105
                    - (0.0649821 - (0.0347962 - (0.0116720 - 0.00168691 * z) * z) * z) * z)
                    * z);
        (1.0 - cdf).clamp(0.0, 1.0)
    } else {
        let inner = (1.0776
            - (2.30695 - (0.43424 - (0.082433 - (0.008056 - 0.0003146 * z) * z) * z) * z) * z)
            .exp();
        // 1 - exp(-inner), without cancellation.
        (-(-inner).exp_m1()).clamp(0.0, 1.0)
    }
}

/// Test 20: Anderson-Darling test of 32-bit words against the uniform
/// distribution (words rather than bytes: see `to_unit_floats`).
pub fn anderson_darling(data: &[u8]) -> TestResult {
    let name = "Anderson-Darling";
    let mut sorted = to_unit_floats(data);
    let n = sorted.len();
    if n < 50 {
        return insufficient(name, 200, data.len());
    }
    sorted.sort_by(|a, b| a.total_cmp(b));

    let nf = n as f64;
    let mut s = 0.0;
    for i in 0..n {
        let u = sorted[i].clamp(1e-15, 1.0 - 1e-15);
        let u_rev = sorted[n - 1 - i].clamp(1e-15, 1.0 - 1e-15);
        s += (2.0 * (i + 1) as f64 - 1.0) * (u.ln() + (1.0 - u_rev).ln());
    }
    // Case 0 (distribution fully specified): no small-sample modification.
    let a2 = -nf - s / nf;
    from_p(
        name,
        anderson_darling_sf(a2),
        a2,
        format!("A^2={a2:.4}, n={n} words"),
    )
}

// ═══════════════════════════════════════════════════════════════════════════════
// 8. PATTERN TESTS
// ═══════════════════════════════════════════════════════════════════════════════

/// Test 21: Overlapping template -- number of occurrences of the bit pattern
/// 1111, overlapping ones included. The p-value is two-sided, from the
/// count's own distribution (see [`PatternCount`]).
pub fn overlapping_template(data: &[u8]) -> TestResult {
    let name = "Overlapping Template";
    const TEMPLATE: [u8; 4] = [1, 1, 1, 1];
    let bits = to_bits(data);
    let n = bits.len();
    if n < 1000 {
        return insufficient(name, 1000, n);
    }
    let count = bits
        .windows(TEMPLATE.len())
        .filter(|w| *w == TEMPLATE)
        .count() as u64;
    template_result(name, &PatternCount::new(&TEMPLATE, true), n, count)
}

/// Test 22: Non-overlapping template -- number of occurrences of the bit
/// pattern 0011, the search starting over after each. The p-value is
/// two-sided, from the count's own distribution (see [`PatternCount`]).
pub fn non_overlapping_template(data: &[u8]) -> TestResult {
    let name = "Non-overlapping Template";
    const TEMPLATE: [u8; 4] = [0, 0, 1, 1];
    let m = TEMPLATE.len();
    let bits = to_bits(data);
    let n = bits.len();
    if n < 1000 {
        return insufficient(name, 1000, n);
    }

    let mut count = 0u64;
    let mut i = 0;
    while i + m <= n {
        if bits[i..i + m] == TEMPLATE {
            count += 1;
            i += m;
        } else {
            i += 1;
        }
    }
    template_result(name, &PatternCount::new(&TEMPLATE, false), n, count)
}

fn template_result<const M: usize>(
    name: &str,
    pattern: &PatternCount<M>,
    n: usize,
    count: u64,
) -> TestResult {
    let (expected, variance) = pattern.moments(n as u64);
    let z = (count as f64 - expected) / variance.sqrt();
    from_p(
        name,
        pattern.two_sided_p(n as u64, count),
        z.abs(),
        format!("count={count}, expected={expected:.0}"),
    )
}

/// Test 23: Maurer's universal statistical test (L=6, Q=640).
pub fn maurers_universal(data: &[u8]) -> TestResult {
    let name = "Maurer's Universal";
    let l = 6usize;
    let q = 640usize;
    let bits = to_bits(data);
    let n_bits = bits.len();
    let total_blocks = n_bits / l;
    if total_blocks <= q {
        return insufficient(name, (q + 100) * l, n_bits);
    }
    let k = total_blocks - q;
    if k < 100 || q < 10 * (1 << l) {
        return insufficient(name, (q + 100) * l, n_bits);
    }

    let num_patterns = 1usize << l;
    let mut table = vec![0usize; num_patterns];

    for i in 0..q {
        let mut block = 0usize;
        for j in 0..l {
            block = (block << 1) | bits[i * l + j] as usize;
        }
        table[block] = i + 1;
    }

    let mut total = 0.0f64;
    for i in q..q + k {
        let mut block = 0usize;
        for j in 0..l {
            block = (block << 1) | bits[i * l + j] as usize;
        }
        let prev = table[block];
        let distance = if prev > 0 {
            (i + 1 - prev) as f64
        } else {
            (i + 1) as f64
        };
        total += distance.log2();
        table[block] = i + 1;
    }

    let fn_val = total / k as f64;
    let expected = 5.2177052;
    let variance = 2.954;
    // sigma = c * sqrt(variance / K), with c from Coron & Naccache (1998):
    // c^2 = d(L) + e(L) * 2^L / K, d(6) = 0.3489769, e(6) = 0.3941338.
    // Maurer's heuristic for c in NIST SP 800-22 2.9.4 is 4% too small for
    // L = 6 (20% at K = 100).
    let kf = k as f64;
    let c = (0.3489769 + 0.3941338 * num_patterns as f64 / kf).sqrt();
    let sigma = c * (variance / kf).sqrt();
    let z = (fn_val - expected) / sigma.max(1e-10);
    let p = maurer_p(z, kf);
    TestResult {
        name: name.to_string(),
        passed: TestResult::pass_from_p(Some(p), 0.01),
        p_value: Some(p),
        statistic: fn_val,
        details: format!("fn={fn_val:.4}, expected={expected:.4}, L={l}"),
        grade: TestResult::grade_from_p(Some(p)),
    }
}

/// Two-sided p-value of Maurer's statistic over `k` blocks, `z` standard
/// deviations from its mean.
///
/// The statistic is a mean of logarithms of distances, which have a long
/// lower tail, so it is skewed: by -(2.054 - 67.4 / K - 620 / K^2) / sqrt(K),
/// which is a fit to measurements (the ignored test `maurer_skewness`), as
/// there is no formula for it. The gamma distribution with that skewness
/// (see [`skewed_two_sided_p`]) also has close to the measured kurtosis. A
/// normal distribution gave p < 1e-6 three times too often for 800 bytes.
fn maurer_p(z: f64, k: f64) -> f64 {
    skewed_two_sided_p(z, -(2.054 - 67.4 / k - 620.0 / (k * k)) / k.sqrt())
}

// ═══════════════════════════════════════════════════════════════════════════════
// 9. ADVANCED TESTS
// ═══════════════════════════════════════════════════════════════════════════════

fn gf2_rank(matrix: &[u8], rows: usize, cols: usize) -> usize {
    let mut m: Vec<Vec<u8>> = (0..rows)
        .map(|r| matrix[r * cols..(r + 1) * cols].to_vec())
        .collect();
    let mut rank = 0;
    for col in 0..cols {
        let mut pivot = None;
        for (row, m_row) in m.iter().enumerate().take(rows).skip(rank) {
            if m_row[col] == 1 {
                pivot = Some(row);
                break;
            }
        }
        let pivot = match pivot {
            Some(p) => p,
            None => continue,
        };
        m.swap(rank, pivot);
        for row in 0..rows {
            if row != rank && m[row][col] == 1 {
                let rank_row = m[rank].clone();
                for (m_c, r_c) in m[row].iter_mut().zip(rank_row.iter()) {
                    *m_c ^= r_c;
                }
            }
        }
        rank += 1;
    }
    rank
}

/// Probability that a random `rows` x `cols` binary matrix has rank `r`.
fn rank_probability(rows: usize, cols: usize, r: usize) -> f64 {
    let mut p = 2f64.powi((r * (rows + cols - r)) as i32 - (rows * cols) as i32);
    for i in 0..r {
        let i = i as i32;
        p *= (1.0 - 2f64.powi(i - cols as i32)) * (1.0 - 2f64.powi(i - rows as i32))
            / (1.0 - 2f64.powi(i - r as i32));
    }
    p
}

/// Test 24: Binary matrix rank -- GF(2) Gaussian elimination on 32x32 binary
/// matrices.
pub fn binary_matrix_rank(data: &[u8]) -> TestResult {
    let name = "Binary Matrix Rank";
    let bits = to_bits(data);
    let n = bits.len();
    let m_size = 32;
    let q_size = 32;
    let bits_per_matrix = m_size * q_size;
    let num_matrices = n / bits_per_matrix;
    if num_matrices < 38 {
        return insufficient(name, 38 * bits_per_matrix, n);
    }

    let mut full_rank = 0u64;
    let mut rank_m1 = 0u64;
    let min_dim = m_size.min(q_size);
    for i in 0..num_matrices {
        let start = i * bits_per_matrix;
        let matrix = &bits[start..start + bits_per_matrix];
        let rank = gf2_rank(matrix, m_size, q_size);
        if rank == min_dim {
            full_rank += 1;
        } else if rank == min_dim - 1 {
            rank_m1 += 1;
        }
    }
    let rest = num_matrices as u64 - full_rank - rank_m1;

    let p_full = rank_probability(m_size, q_size, min_dim);
    let p_m1 = rank_probability(m_size, q_size, min_dim - 1);
    let p_rest = 1.0 - p_full - p_m1;
    // G-test rather than NIST's Pearson chi-squared (see `g_test`), and
    // exact for up to 1730 matrices (221 kB).
    let (g, p) = g_test(&[full_rank, rank_m1, rest], &[p_full, p_m1, p_rest]);
    TestResult {
        name: name.to_string(),
        passed: TestResult::pass_from_p(Some(p), 0.01),
        p_value: Some(p),
        statistic: g,
        details: format!("N={num_matrices}, full={full_rank}, full-1={rank_m1}"),
        grade: TestResult::grade_from_p(Some(p)),
    }
}

/// Berlekamp-Massey over GF(2), reusing its buffers between blocks.
struct BerlekampMassey {
    c: Vec<u8>,
    b: Vec<u8>,
    t: Vec<u8>,
}

impl BerlekampMassey {
    fn new(n: usize) -> Self {
        BerlekampMassey {
            c: vec![0; n + 1],
            b: vec![0; n + 1],
            t: vec![0; n + 1],
        }
    }

    /// Length of the shortest LFSR that generates `s` (bits as 0/1 bytes).
    fn linear_complexity(&mut self, s: &[u8]) -> usize {
        let n = s.len();
        if self.c.len() < n + 1 {
            *self = Self::new(n);
        }
        let (c, b, t) = (&mut self.c[..=n], &mut self.b[..=n], &mut self.t[..=n]);
        c.fill(0);
        b.fill(0);
        c[0] = 1;
        b[0] = 1;
        let mut l = 0usize;
        let mut last = 0usize; // index of the last length change, plus one
        for i in 0..n {
            let d = s[i]
                ^ c[1..=l]
                    .iter()
                    .zip(s[..i].iter().rev())
                    .fold(0, |acc, (&cj, &sj)| acc ^ (cj & sj));
            if d == 1 {
                t.copy_from_slice(c);
                let shift = i + 1 - last;
                for (cj, &bj) in c[shift..].iter_mut().zip(b.iter()) {
                    *cj ^= bj;
                }
                if 2 * l <= i {
                    l = i + 1 - l;
                    last = i + 1;
                    b.copy_from_slice(t);
                }
            }
        }
        l
    }
}

#[cfg(test)]
fn berlekamp_massey(seq: &[u8]) -> usize {
    BerlekampMassey::new(seq.len()).linear_complexity(seq)
}

/// Test 25: Linear complexity (NIST SP 800-22 2.10) -- distribution of the
/// Berlekamp-Massey LFSR complexity of 500-bit blocks. Catches LFSR-based
/// generators, which most other tests miss. The binned complexities are
/// compared with NIST's probabilities by a G-test.
pub fn linear_complexity(data: &[u8]) -> TestResult {
    let name = "Linear Complexity";
    const M: usize = 500;
    const MIN_BLOCKS: usize = 200;
    const PROBS: [f64; 7] = [
        1.0 / 96.0,
        1.0 / 32.0,
        1.0 / 8.0,
        1.0 / 2.0,
        1.0 / 4.0,
        1.0 / 16.0,
        1.0 / 48.0,
    ];
    let bits = to_bits(data);
    let n = bits.len();
    let num_blocks = n / M;
    if num_blocks < MIN_BLOCKS {
        return insufficient(name, MIN_BLOCKS * M, n);
    }

    let m = M as f64;
    // (-1)^M. NIST's mu has (-1)^(M+1), which is -sign.
    let sign = if M.is_multiple_of(2) { 1.0 } else { -1.0 };
    let mu = m / 2.0 + (9.0 - sign) / 36.0 - (m / 3.0 + 2.0 / 9.0) / 2f64.powi(M as i32);

    let mut bm = BerlekampMassey::new(M);
    let mut observed = [0u64; 7];
    let mut total_complexity = 0u64;
    for block in bits.as_chunks::<M>().0.iter().take(num_blocks) {
        let l = bm.linear_complexity(block);
        total_complexity += l as u64;
        let t = sign * (l as f64 - mu) + 2.0 / 9.0;
        let bin = match t {
            t if t <= -2.5 => 0,
            t if t <= -1.5 => 1,
            t if t <= -0.5 => 2,
            t if t <= 0.5 => 3,
            t if t <= 1.5 => 4,
            t if t <= 2.5 => 5,
            _ => 6,
        };
        observed[bin] += 1;
    }

    // G-test rather than NIST's Pearson chi-squared (see `g_test`): the
    // outer bins expect only N/96 and N/48 blocks.
    let (g, p) = g_test(&observed, &PROBS);
    let mean_c = total_complexity as f64 / num_blocks as f64;
    from_p(
        name,
        p,
        g,
        format!("N={num_blocks}, M={M}, mean_complexity={mean_c:.1}"),
    )
}

/// Test 26: Cumulative sums (CUSUM) -- detect drift/bias.
pub fn cusum_test(data: &[u8]) -> TestResult {
    let name = "Cumulative Sums";
    let bits = to_bits(data);
    let n = bits.len();
    if n < 100 {
        return insufficient(name, 100, n);
    }

    let mut cumsum = Vec::with_capacity(n);
    let mut s: i64 = 0;
    for &bit in &bits {
        s += if bit == 1 { 1 } else { -1 };
        cumsum.push(s);
    }
    let z = cumsum.iter().map(|&x| x.unsigned_abs()).max().unwrap() as f64;
    if z < 1e-10 {
        return TestResult {
            name: name.to_string(),
            passed: true,
            p_value: Some(1.0),
            statistic: 0.0,
            details: format!("max|S|=0, n={n}"),
            grade: 'A',
        };
    }

    let nf = n as f64;
    let sqrt_n = nf.sqrt();
    let norm = Normal::standard();
    // NIST SP 800-22 2.13.4.
    let p = if z < sqrt_n {
        let phi = |x: f64| norm.cdf(x * z / sqrt_n);
        let k_end = ((nf / z - 1.0) / 4.0) as i64;
        let sum1: f64 = (((-nf / z + 1.0) / 4.0) as i64..=k_end)
            .map(|k| phi(4.0 * k as f64 + 1.0) - phi(4.0 * k as f64 - 1.0))
            .sum();
        let sum2: f64 = (((-nf / z - 3.0) / 4.0) as i64..=k_end)
            .map(|k| phi(4.0 * k as f64 + 3.0) - phi(4.0 * k as f64 + 1.0))
            .sum();
        (1.0 - sum1 + sum2).clamp(0.0, 1.0)
    } else {
        // The same, with the terms paired off into a sum of upper tails:
        // 4 (Q(a) - Q(3a) + Q(5a) - ...) for a = z / sqrt(n). One minus the
        // sums is nothing but rounding errors below 1e-16; this stays
        // accurate however small.
        let tail = |x: f64| 0.5 * erfc(x * z / sqrt_n / SQRT_2);
        let mut sum = 0.0;
        for j in 0..20 {
            let term = tail((2 * j + 1) as f64);
            sum += if j % 2 == 0 { term } else { -term };
            if term < 1e-17 * sum {
                break;
            }
        }
        (4.0 * sum).clamp(0.0, 1.0)
    };
    TestResult {
        name: name.to_string(),
        passed: TestResult::pass_from_p(Some(p), 0.01),
        p_value: Some(p),
        statistic: z,
        details: format!("max|S|={z:.1}, n={n}"),
        grade: TestResult::grade_from_p(Some(p)),
    }
}

/// Test 27: Random excursions (NIST SP 800-22 2.14) -- how often the
/// cumulative-sum random walk visits each state -4..=4 per excursion from
/// zero.
///
/// Needs at least 10^6 bits and 500 excursions (cycles), which a random walk
/// of 10^6 bits reaches ~60% of the time; otherwise the result is
/// "Insufficient data". Each state's visit counts are compared with NIST's
/// probabilities by a G-test; the eight per-state p-values are
/// Bonferroni-combined.
pub fn random_excursions(data: &[u8]) -> TestResult {
    let name = "Random Excursions";
    const MIN_CYCLES: u64 = 500;
    // NIST requires n >= 10^6; shorter walks that happen to reach 500 cycles
    // are a biased selection with too-small expected counts.
    const MIN_BITS: usize = 1_000_000;
    let bits = to_bits(data);
    let n = bits.len();
    if n < MIN_BITS {
        return insufficient(name, MIN_BITS, n);
    }

    // table[state][k]: cycles in which the state was visited k times (k = 5
    // means >= 5).
    let mut table = [[0u64; 6]; 8];
    let mut in_cycle = [0u64; 8];
    let mut cycles = 0u64;
    let state_index = |s: i64| -> Option<usize> {
        match s {
            -4..=-1 => Some((s + 4) as usize),
            1..=4 => Some((s + 3) as usize),
            _ => None,
        }
    };
    let mut close_cycle = |in_cycle: &mut [u64; 8]| {
        for (row, count) in table.iter_mut().zip(in_cycle.iter_mut()) {
            row[(*count).min(5) as usize] += 1;
            *count = 0;
        }
    };

    let mut s: i64 = 0;
    for &bit in &bits {
        s += if bit == 1 { 1 } else { -1 };
        if s == 0 {
            cycles += 1;
            close_cycle(&mut in_cycle);
        } else if let Some(i) = state_index(s) {
            in_cycle[i] += 1;
        }
    }
    if s != 0 {
        cycles += 1;
        close_cycle(&mut in_cycle);
    }

    if cycles < MIN_CYCLES {
        return TestResult {
            name: name.to_string(),
            passed: false,
            p_value: None,
            statistic: cycles as f64,
            details: format!("{INSUFFICIENT_DATA}: only {cycles} cycles (need {MIN_CYCLES})"),
            grade: 'F',
        };
    }

    let j = cycles as f64;
    let states = [-4i64, -3, -2, -1, 1, 2, 3, 4];
    let mut min_p = 1.0f64;
    let mut worst = 0i64;
    for (row, &x) in table.iter().zip(&states) {
        let a = 1.0 / (2.0 * x.unsigned_abs() as f64);
        let mut probs = [0.0f64; 6];
        probs[0] = 1.0 - a;
        for (k, p) in probs.iter_mut().enumerate().take(5).skip(1) {
            *p = a * a * (1.0 - a).powi(k as i32 - 1);
        }
        probs[5] = a * (1.0 - a).powi(4);
        // G-test rather than NIST's Pearson chi-squared (see `g_test`).
        let (_, p) = g_test(row, &probs);
        // A NaN p-value is the one to go by, so that it fails: `p < min_p`
        // alone would pass it over.
        if p < min_p || p.is_nan() {
            min_p = p;
            worst = x;
        }
    }
    from_p(
        name,
        bonferroni(min_p, states.len()),
        j,
        format!("cycles={cycles}, worst state x={worst} (p={min_p:.4})"),
    )
}

/// Birthdays per year (m) in the birthday spacing test.
const BIRTHDAYS: usize = 512;
/// Days per year (n) in the birthday spacing test (24-bit birthdays).
const BIRTHDAY_DAYS: f64 = (1u64 << 24) as f64;

/// Expected number of repeated spacings per year: 1.9814.
///
/// Marsaglia's m^3 / 4n = 2 is the limit for large m. The m - 1 spacings
/// form (m-1)(m-2)/2 pairs, each equal with probability m / 2n, and a
/// spacing that occurs three times counts as two repeats rather than three
/// pairs (m^5 / 18n^2 such triples). The 1% difference adds up over many
/// years: with 2 per year, 6% of random 10 MB inputs failed.
fn birthday_repeats_per_year() -> f64 {
    let m = BIRTHDAYS as f64;
    m * (m - 1.0) * (m - 2.0) / (4.0 * BIRTHDAY_DAYS)
        - m.powi(5) / (18.0 * BIRTHDAY_DAYS * BIRTHDAY_DAYS)
}

/// Test 28: Birthday spacing (Marsaglia) -- 512 "birthdays" (24-bit values)
/// per 2^24-day "year"; the number of repeated spacings between sorted
/// birthdays is ~Poisson(1.98) per year (not quite Marsaglia's m^3 / 4n = 2:
/// see `birthday_repeats_per_year`). Counts are summed over all years and
/// tested two-sided.
pub fn birthday_spacing(data: &[u8]) -> TestResult {
    let name = "Birthday Spacing";
    let n = data.len();
    let years = n / (3 * BIRTHDAYS);
    if years < 1 {
        return insufficient(name, 3 * BIRTHDAYS, n);
    }

    let mut duplicates = 0u64;
    let mut birthdays = vec![0u32; BIRTHDAYS];
    let mut spacings = vec![0u32; BIRTHDAYS - 1];
    for year in data.as_chunks::<{ 3 * BIRTHDAYS }>().0.iter().take(years) {
        for (b, &[x, y, z]) in birthdays.iter_mut().zip(year.as_chunks::<3>().0) {
            *b = u32::from_be_bytes([0, x, y, z]);
        }
        birthdays.sort_unstable();
        for (s, w) in spacings.iter_mut().zip(birthdays.windows(2)) {
            *s = w[1] - w[0];
        }
        spacings.sort_unstable();
        duplicates += spacings.windows(2).filter(|w| w[0] == w[1]).count() as u64;
    }

    let lambda = years as f64 * birthday_repeats_per_year();
    let poisson = Poisson::new(lambda).unwrap();
    let p_lower = poisson.cdf(duplicates);
    let p_upper = if duplicates > 0 {
        poisson.sf(duplicates - 1)
    } else {
        1.0
    };
    from_p(
        name,
        (2.0 * p_lower.min(p_upper)).min(1.0),
        duplicates as f64,
        format!("duplicates={duplicates}, expected={lambda:.1}, years={years}"),
    )
}

// ═══════════════════════════════════════════════════════════════════════════════
// 10. PRACTICAL TESTS
// ═══════════════════════════════════════════════════════════════════════════════

/// Test 29: Bit avalanche -- adjacent bytes should differ by ~4 bits (50%).
pub fn bit_avalanche(data: &[u8]) -> TestResult {
    let name = "Bit Avalanche";
    let n = data.len();
    if n < 100 {
        return insufficient(name, 100, n);
    }

    let mut total_diffs = 0u64;
    let pairs = n - 1;
    for i in 0..pairs {
        total_diffs += (data[i] ^ data[i + 1]).count_ones() as u64;
    }
    let mean_diff = total_diffs as f64 / pairs as f64;
    // The XORs of adjacent bytes are independent uniform bytes if the bytes
    // are, so the differing bits are 8 * pairs fair coin flips.
    let p = binomial_two_sided_p(total_diffs, 8 * pairs as u64, 0.5);
    TestResult {
        name: name.to_string(),
        passed: TestResult::pass_from_p(Some(p), 0.01),
        p_value: Some(p),
        statistic: mean_diff,
        details: format!("mean_diff={mean_diff:.3}/8 bits, expected=4.0"),
        grade: TestResult::grade_from_p(Some(p)),
    }
}

/// Test 30: Monte Carlo pi -- number of (x, y) points (32-bit coordinates)
/// inside the unit quarter circle, each of which is with probability pi/4:
/// an exact binomial test.
pub fn monte_carlo_pi(data: &[u8]) -> TestResult {
    let name = "Monte Carlo Pi";
    let coords = to_unit_floats(data);
    let pairs = coords.len() / 2;
    if pairs < 100 {
        return insufficient(name, 800, data.len());
    }
    let inside = coords
        .as_chunks::<2>()
        .0
        .iter()
        .filter(|[x, y]| x * x + y * y <= 1.0)
        .count();
    let pi_est = 4.0 * inside as f64 / pairs as f64;
    from_p(
        name,
        binomial_two_sided_p(inside as u64, pairs as u64, PI / 4.0),
        pi_est,
        format!(
            "pi~={pi_est:.6}, error={:.4}%",
            (pi_est - PI).abs() / PI * 100.0
        ),
    )
}

/// Test 31: Mean and variance -- mean (~127.5) and variance (~5461.25) of
/// uniform bytes.
///
/// Both are tested against their means and variances for the discrete
/// uniform distribution, the mean as a normal statistic and the variance as
/// a skewed one (see [`skewed_two_sided_p`]), and combined with a Bonferroni
/// correction. (A chi-squared test of the variance would assume normally
/// distributed data.)
pub fn mean_variance(data: &[u8]) -> TestResult {
    let name = "Mean & Variance";
    let n = data.len();
    if n < 50 {
        return insufficient(name, 50, n);
    }
    let arr: Vec<f64> = data.iter().map(|&b| b as f64).collect();
    let nf = n as f64;
    let mean: f64 = arr.iter().sum::<f64>() / nf;
    let var: f64 = arr.iter().map(|x| (x - mean) * (x - mean)).sum::<f64>() / (nf - 1.0);

    // Discrete uniform on 0..=255.
    let levels = 256.0f64;
    let expected_mean = 127.5;
    let expected_var = (levels * levels - 1.0) / 12.0; // 5461.25
    let fourth_moment = (levels * levels - 1.0) * (3.0 * levels * levels - 7.0) / 240.0;

    let z_mean = (mean - expected_mean) / (expected_var / nf).sqrt();
    // The variance of the sample variance:
    // (mu4 - sigma^4 (n - 3) / (n - 1)) / n. Without the (n - 3) / (n - 1),
    // which is what estimating the mean costs, it is 5% too small for 50
    // bytes.
    let var_of_var = (fourth_moment - expected_var * expected_var * (nf - 3.0) / (nf - 1.0)) / nf;
    let z_var = (var - expected_var) / var_of_var.sqrt();
    // The skewness of the sample variance is that of the squared deviation
    // of a byte from 127.5, (mu6 - 3 mu4 mu2 + 2 mu2^3) / (mu4 - mu2^2)^1.5
    // = 0.639, over sqrt(n). (The mean has none.)
    let sixth_moment =
        (levels * levels - 1.0) * (3.0 * levels.powi(4) - 18.0 * levels * levels + 31.0) / 1344.0;
    let skewness = (sixth_moment - 3.0 * fourth_moment * expected_var + 2.0 * expected_var.powi(3))
        / (fourth_moment - expected_var * expected_var).powf(1.5)
        / nf.sqrt();
    let p = bonferroni(
        smaller_p(two_sided_p(z_mean), skewed_two_sided_p(z_var, skewness)),
        2,
    );
    from_p(
        name,
        p,
        z_mean.abs(),
        format!("mean={mean:.2} (exp 127.5), var={var:.1} (exp {expected_var:.1})"),
    )
}

// ═══════════════════════════════════════════════════════════════════════════════
// Test battery
// ═══════════════════════════════════════════════════════════════════════════════

type TestFn = fn(&[u8]) -> TestResult;

/// The battery, in the order of [`run_all_tests`].
const TESTS: [(&str, TestFn); 31] = [
    // Frequency (3)
    ("Monobit Frequency", monobit_frequency),
    ("Block Frequency", block_frequency),
    ("Byte Frequency", byte_frequency),
    // Runs (2)
    ("Runs Test", runs_test),
    ("Longest Run of Ones", longest_run_of_ones),
    // Serial (2)
    ("Serial Test", serial_test),
    ("Approximate Entropy", approximate_entropy),
    // Spectral (2)
    ("DFT Spectral", dft_spectral),
    ("Spectral Flatness", spectral_flatness),
    // Entropy (5)
    ("Shannon Entropy", shannon_entropy),
    ("Min-Entropy", min_entropy),
    ("Permutation Entropy", permutation_entropy),
    ("Compression Ratio", compression_ratio),
    ("Kolmogorov Complexity", kolmogorov_complexity),
    // Correlation (4)
    ("Autocorrelation", autocorrelation),
    ("Serial Correlation", serial_correlation),
    ("Lag-N Correlation", lag_n_correlation),
    ("Cross-Correlation", cross_correlation),
    // Distribution (2)
    ("Kolmogorov-Smirnov", ks_test),
    ("Anderson-Darling", anderson_darling),
    // Pattern (3)
    ("Overlapping Template", overlapping_template),
    ("Non-overlapping Template", non_overlapping_template),
    ("Maurer's Universal", maurers_universal),
    // Advanced (5)
    ("Binary Matrix Rank", binary_matrix_rank),
    ("Linear Complexity", linear_complexity),
    ("Cumulative Sums", cusum_test),
    ("Random Excursions", random_excursions),
    ("Birthday Spacing", birthday_spacing),
    // Practical (3)
    ("Bit Avalanche", bit_avalanche),
    ("Monte Carlo Pi", monte_carlo_pi),
    ("Mean & Variance", mean_variance),
];

/// Runs the 31-test battery on `data`. A panic in a test isn't caught: none
/// of them panics on any data (see the test `degenerate_data_is_handled`),
/// so one that does is a bug, and the panic is what says where.
pub fn run_all_tests(data: &[u8]) -> Vec<TestResult> {
    TESTS.iter().map(|(_, test)| test(data)).collect()
}

/// Overall quality score (0-100): the mean of the grades (A=100, B=75, C=50,
/// D=25, F=0) of the tests that had enough data to run.
pub fn calculate_quality_score(results: &[TestResult]) -> f64 {
    let results: Vec<&TestResult> = results.iter().filter(|r| !r.is_inapplicable()).collect();
    if results.is_empty() {
        return 0.0;
    }
    let total: f64 = results
        .iter()
        .map(|r| match r.grade {
            'A' => 100.0,
            'B' => 75.0,
            'C' => 50.0,
            'D' => 25.0,
            _ => 0.0,
        })
        .sum();
    total / results.len() as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pseudo_random(n: usize) -> Vec<u8> {
        let mut data = Vec::with_capacity(n);
        let mut state: u64 = 0xDEAD_BEEF_CAFE_BABE;
        for _ in 0..n {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            data.push((state >> 33) as u8);
        }
        data
    }

    #[test]
    fn test_to_bits() {
        let data = [0b10110001u8];
        let bits = to_bits(&data);
        assert_eq!(bits, vec![1, 0, 1, 1, 0, 0, 0, 1]);
    }

    #[test]
    fn test_grade_from_p() {
        assert_eq!(TestResult::grade_from_p(Some(0.5)), 'A');
        assert_eq!(TestResult::grade_from_p(Some(0.05)), 'B');
        assert_eq!(TestResult::grade_from_p(Some(0.005)), 'C');
        assert_eq!(TestResult::grade_from_p(Some(0.0005)), 'D');
        assert_eq!(TestResult::grade_from_p(Some(0.00000001)), 'F');
        assert_eq!(TestResult::grade_from_p(None), 'F');
    }

    #[test]
    fn test_pass_from_p() {
        assert!(TestResult::pass_from_p(Some(0.05), 0.01));
        assert!(!TestResult::pass_from_p(Some(0.005), 0.01));
        assert!(!TestResult::pass_from_p(None, 0.01));
    }

    #[test]
    fn test_insufficient_data() {
        let data = [0u8; 5];
        let result = monobit_frequency(&data);
        assert!(!result.passed);
        assert!(result.details.contains("Insufficient"));
    }

    #[test]
    fn test_constant_data_fails() {
        let data = vec![0u8; 1000];
        let results = run_all_tests(&data);
        let passed_count = results.iter().filter(|r| r.passed).count();
        assert!(passed_count < results.len() / 2);
    }

    #[test]
    fn test_pseudo_random_passes() {
        let data = pseudo_random(10000);
        let results = run_all_tests(&data);
        let passed_count = results.iter().filter(|r| r.passed).count();
        assert!(
            passed_count > results.len() / 2,
            "Only {passed_count}/{} tests passed",
            results.len()
        );
    }

    #[test]
    fn test_quality_score() {
        let results = vec![
            TestResult {
                name: "A".into(),
                passed: true,
                p_value: Some(0.5),
                statistic: 0.0,
                details: String::new(),
                grade: 'A',
            },
            TestResult {
                name: "F".into(),
                passed: false,
                p_value: Some(0.0),
                statistic: 0.0,
                details: String::new(),
                grade: 'F',
            },
        ];
        let score = calculate_quality_score(&results);
        assert!((score - 50.0).abs() < 0.01);
    }

    #[test]
    fn test_all_31_tests_present() {
        let data = pseudo_random(10000);
        let results = run_all_tests(&data);
        assert_eq!(results.len(), 31);
    }

    #[test]
    fn test_monobit_basic() {
        let data = pseudo_random(1000);
        let result = monobit_frequency(&data);
        assert!(result.p_value.is_some());
    }

    #[test]
    fn test_shannon_entropy_random() {
        let data = pseudo_random(10000);
        let result = shannon_entropy(&data);
        assert!(
            result.statistic > 7.0,
            "Shannon entropy too low: {}",
            result.statistic
        );
    }

    #[test]
    fn test_compression_ratio_random() {
        let data = pseudo_random(10000);
        let result = compression_ratio(&data);
        assert!(
            result.statistic > 0.9,
            "Compression ratio too low: {}",
            result.statistic
        );
    }

    #[test]
    fn test_calculate_quality_score_empty() {
        assert_eq!(calculate_quality_score(&[]), 0.0);
    }

    /// xoshiro256** -- deterministic, statistically strong, dependency-free.
    struct Xoshiro([u64; 4]);

    impl Xoshiro {
        fn new(seed: u64) -> Self {
            let mut z = seed;
            let mut next = || {
                z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut x = z;
                x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                x ^ (x >> 31)
            };
            Xoshiro([next(), next(), next(), next()])
        }

        fn next_u64(&mut self) -> u64 {
            let s = &mut self.0;
            let result = s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
            let t = s[1] << 17;
            s[2] ^= s[0];
            s[3] ^= s[1];
            s[1] ^= s[2];
            s[0] ^= s[3];
            s[2] ^= t;
            s[3] = s[3].rotate_left(45);
            result
        }

        fn bytes(&mut self, n: usize) -> Vec<u8> {
            (0..n.div_ceil(8))
                .flat_map(|_| self.next_u64().to_le_bytes())
                .take(n)
                .collect()
        }
    }

    #[test]
    fn berlekamp_massey_known_values() {
        // The example of NIST SP 800-22 2.10.8.
        let bits: Vec<u8> = "1101011110001".bytes().map(|b| b - b'0').collect();
        assert_eq!(berlekamp_massey(&bits), 4);
        assert_eq!(berlekamp_massey(&[0; 10]), 0);
        assert_eq!(berlekamp_massey(&[1; 10]), 1);
        assert_eq!(berlekamp_massey(&[0, 0, 0, 0, 1]), 5);
    }

    #[test]
    fn distribution_functions() {
        // NIST SP 800-22 2.5: 32x32 rank probabilities.
        assert!((rank_probability(32, 32, 32) - 0.2888).abs() < 1e-4);
        assert!((rank_probability(32, 32, 31) - 0.5776).abs() < 1e-4);
        // Kolmogorov: the 5% and 1% critical values, and the series for
        // small lambda.
        assert!((kolmogorov_sf(1.358) - 0.05).abs() < 1e-3);
        assert!((kolmogorov_sf(1.628) - 0.01).abs() < 1e-3);
        assert!((kolmogorov_sf(0.5) - 0.9639).abs() < 1e-3);
        // Anderson-Darling critical values for case 0.
        assert!((anderson_darling_sf(1.933) - 0.10).abs() < 1e-3);
        assert!((anderson_darling_sf(2.492) - 0.05).abs() < 1e-3);
        assert!((anderson_darling_sf(3.070) - 0.025).abs() < 1e-3);
        assert!((anderson_darling_sf(3.857) - 0.01).abs() < 1e-3);
        // Anderson-Darling far tail, against the exact limiting distribution
        // (Anderson & Darling's series, confirmed by numerical inversion of
        // sum Z_j^2 / (j (j + 1))).
        for (z, exact) in [
            (5.967, 1.0026e-3),
            (7.0, 3.3017e-4),
            (8.0, 1.1381e-4),
            (9.0, 3.9534e-5),
            (10.0, 1.3815e-5),
            (12.0, 1.7103e-6),
            (15.0, 7.6332e-8),
            (20.0, 4.4651e-10),
        ] {
            let p = anderson_darling_sf(z);
            assert!(
                (p / exact - 1.0).abs() < 0.03,
                "A^2={z}: {p:e} vs {exact:e}"
            );
        }
        // No large jump where the two approximations meet.
        let (below, above) = (anderson_darling_sf(7.999_999), anderson_darling_sf(8.0));
        assert!((below / above - 1.0).abs() < 0.03, "{below:e} vs {above:e}");
        assert!((birthday_repeats_per_year() - 1.98135).abs() < 1e-5);
    }

    #[test]
    fn g_test_matches_chi_squared() {
        let (g, p) = g_test(&[250, 250, 500], &[0.25, 0.25, 0.5]);
        assert!(g.abs() < 1e-9 && (p - 1.0).abs() < 1e-9);
        // With large counts G is close to Pearson's chi-squared
        // (100^2 / 10000 + 100^2 / 20000 = 1.5 here), and chi-squared.
        let (g, p) = g_test(&[10_100, 10_000, 19_900], &[0.25, 0.25, 0.5]);
        assert!((g - 1.5).abs() < 0.01, "{g}");
        assert!((p - (-0.75f64).exp()).abs() < 2e-3, "{p}");
        // Empty cells contribute nothing (0 ln 0 = 0) rather than NaN. All
        // of 40 on one side or the other: 2 in 2^40.
        let (g, p) = g_test(&[0, 40], &[0.5, 0.5]);
        assert!(
            g > 50.0 && (p * 2f64.powi(39) - 1.0).abs() < 1e-9,
            "{g} {p}"
        );
    }

    /// An exact p-value is below a level no more often than the level
    /// allows, and at least half as often (what the steps of a count cost).
    #[test]
    fn g_test_is_exact_for_few_counts() {
        // Two cells are a binomial test: 3 of 20 at even odds, or as far
        // the other way.
        let (_, p) = g_test(&[3, 17], &[0.5, 0.5]);
        let exact = 2.0 * (1 + 20 + 190 + 1140) as f64 / 2f64.powi(20);
        assert!((p / exact - 1.0).abs() < 1e-9, "{p} vs {exact}");

        let longest_run = [55.0 / 256.0, 94.0 / 256.0, 59.0 / 256.0, 48.0 / 256.0];
        let full = rank_probability(32, 32, 32);
        let less = rank_probability(32, 32, 31);
        let rank = [full, less, 1.0 - full - less];
        for (probs, n) in [(&longest_run[..], 20), (&rank[..], 38), (&rank[..], 100)] {
            let below = exact_multinomial_calibration(probs, n, &|counts| g_test(counts, probs).1);
            for (k, ratio) in below.iter().enumerate() {
                assert!(
                    (0.5..=1.0 + 1e-9).contains(ratio),
                    "{n} counts, p < 1e-{}: {ratio} times the level",
                    k + 1
                );
            }
        }
    }

    #[test]
    fn g_test_holds_for_sparse_cells() {
        // The saddlepoint approximation against every outcome of 50 counts
        // in the four cells of the longest-run test (the fewest expected in
        // a cell: 9).
        let probs = [55.0 / 256.0, 94.0 / 256.0, 59.0 / 256.0, 48.0 / 256.0];
        let below = exact_multinomial_calibration(&probs, 50, &|counts| {
            saddlepoint_g_test_p(g_statistic(counts, &probs), 50, &probs).unwrap()
        });
        for (k, ratio) in below.iter().enumerate() {
            assert!(
                (0.8..1.1).contains(ratio),
                "p < 1e-{}: {ratio} times the level",
                k + 1
            );
        }
        // A perfect fit, where the approximation itself breaks down.
        assert_eq!(
            saddlepoint_g_test_p(0.0, 256, &[1.0 / 256.0; 256]),
            Some(1.0)
        );
        let p = saddlepoint_g_test_p(1e-3, 96_000, &[1.0 / 96.0, 95.0 / 96.0]).unwrap();
        assert!(p > 0.9, "{p}");

        // A lopsided table (the random excursions test's for x = 4): one
        // cell has 7/8 of the counts, and the others expect 5 to 37. The
        // p-value only falls as G grows, and is close to chi-squared's
        // (above it: these cells are sparse).
        let probs = excursion_probs(4);
        let mut previous = 1.0;
        assert!(saddlepoint_g_test_p(0.02, 504, &probs).unwrap() > 0.999);
        for tenths in 5..300 {
            let g = tenths as f64 / 10.0;
            let p = saddlepoint_g_test_p(g, 504, &probs).unwrap();
            let chi_squared = ChiSquared::new(5.0).unwrap().sf(g);
            assert!(
                p < previous && (0.95..1.9).contains(&(p / chi_squared)),
                "G = {g}: {p} vs {chi_squared}"
            );
            previous = p;
        }

        // 256 bytes: one expected of each value, where G is nothing like
        // chi-squared (its p-values would be below 0.1 a fifth as often as
        // they should).
        let mut rng = Xoshiro::new(0x6);
        let trials = 20_000;
        let p_values: Vec<f64> = (0..trials)
            .map(|_| byte_frequency(&rng.bytes(256)).p_value.unwrap())
            .collect();
        for (level, low, high) in [(0.5, 9_700, 10_300), (0.1, 1_830, 2_170), (0.01, 140, 260)] {
            let below = p_values.iter().filter(|&&p| p < level).count();
            assert!(
                (low..=high).contains(&below),
                "{below} of {trials} p-values below {level}"
            );
        }
    }

    #[test]
    fn runs_are_tested_whatever_the_balance() {
        // 8000 bits with 4200 ones in random order: 4.47 sigma from balance,
        // which the monobit test fails, but with the runs of random bits.
        let mut rng = Xoshiro::new(3);
        let mut bits = vec![0u8; 8000];
        let mut ones = 0;
        while ones < 4200 {
            let i = (rng.next_u64() % 8000) as usize;
            if bits[i] == 0 {
                bits[i] = 1;
                ones += 1;
            }
        }
        let pack = |bits: &[u8]| -> Vec<u8> {
            bits.chunks(8)
                .map(|b| b.iter().fold(0, |acc, &bit| (acc << 1) | bit))
                .collect()
        };
        let data = pack(&bits);
        assert!(!monobit_frequency(&data).passed);
        let r = runs_test(&data);
        assert!(r.p_value.unwrap() > 0.05, "{r:?}");
        // The same bits, sorted: two runs.
        bits.sort_unstable();
        let r = runs_test(&pack(&bits));
        assert!(!r.passed && r.p_value.unwrap() < 1e-300, "{r:?}");
        // Alternating bits: as many runs as bits.
        let r = runs_test(&[0x55; 100]);
        assert!(!r.passed && r.p_value.unwrap() < 1e-200, "{r:?}");
        // Constant data has one run, as it must, but isn't random.
        assert_eq!(runs_test(&[0u8; 1000]).p_value, Some(0.0));
    }

    /// z^2 averages one over random inputs. (With NIST's standard deviations
    /// it averages 1.13 for Maurer's test and 1.06 for the DFT test.)
    #[test]
    fn z_tests_use_the_right_variance() {
        type Score = fn(&TestResult) -> f64;
        // Maurer: the z of a normal statistic with the same p-value, whose
        // square averages one if the p-values are uniform. DFT: the
        // statistic is z itself (its p-value has a continuity correction).
        let from_p_value: Score = |r| Normal::standard().inverse_cdf(r.p_value.unwrap() / 2.0);
        let statistic: Score = |r| r.statistic;
        let trials = 20_000; // standard error 0.01
        for (name, test, z) in [
            (
                "maurer",
                maurers_universal as fn(&[u8]) -> TestResult,
                from_p_value,
            ),
            ("dft", dft_spectral, statistic),
        ] {
            let mut rng = Xoshiro::new(1_000);
            let sum: f64 = (0..trials)
                .map(|_| z(&test(&rng.bytes(1_000))).powi(2))
                .sum();
            let m = sum / trials as f64;
            assert!((m - 1.0).abs() < 0.035, "{name}: mean z^2 = {m:.4}");
        }
    }

    /// As plain z-tests of their counts, the DFT test fails 2.2% and 1.5% of
    /// random data at 8 and 95 bytes, and Monte Carlo pi 1.2% at 1000 bytes.
    #[test]
    fn coarse_counts_stay_under_one_percent() {
        for (name, test, size, trials) in [
            (
                "dft",
                dft_spectral as fn(&[u8]) -> TestResult,
                8usize,
                20_000,
            ),
            ("dft", dft_spectral, 95, 20_000),
            ("monte carlo pi", monte_carlo_pi, 1_000, 100_000),
        ] {
            let mut rng = Xoshiro::new(size as u64 + 7);
            let fails = (0..trials)
                .filter(|_| !test(&rng.bytes(size)).passed)
                .count();
            assert!(
                fails * 1000 <= trials * 11,
                "{name} failed {fails}/{trials} random {size}-byte inputs"
            );
        }
    }

    /// Marsaglia's m^3 / 4n = 2 is 6 standard errors off over this many
    /// years.
    #[test]
    fn birthday_spacing_mean() {
        let mut rng = Xoshiro::new(0xB1D);
        let (calls, years_per_call) = (200, 1_000);
        let repeats: f64 = (0..calls)
            .map(|_| birthday_spacing(&rng.bytes(years_per_call * 3 * BIRTHDAYS)).statistic)
            .sum();
        let years = (calls * years_per_call) as f64;
        let per_year = repeats / years;
        // One year's count has a standard deviation of 1.4.
        let tolerance = 4.0 * 1.4 / years.sqrt();
        assert!(
            (per_year - birthday_repeats_per_year()).abs() < tolerance,
            "{per_year:.4} repeats per year, expected {:.4}",
            birthday_repeats_per_year()
        );
    }

    /// Tests without a p-value have no 1% to aim for: they should never fail
    /// random data, at any size they accept.
    #[test]
    fn metric_tests_accept_random_data_of_any_size() {
        let tests: [fn(&[u8]) -> TestResult; 5] = [
            shannon_entropy,
            min_entropy,
            permutation_entropy,
            compression_ratio,
            kolmogorov_complexity,
        ];
        let mut rng = Xoshiro::new(0x51);
        // Up to the largest of their minimum sizes, and past it.
        for size in (0..=1_100).chain(MIN_ENTROPY_BYTES - 20..=MIN_ENTROPY_BYTES + 200) {
            for _ in 0..8 {
                let data = rng.bytes(size);
                for test in tests {
                    let r = test(&data);
                    assert!(
                        r.passed || r.is_inapplicable(),
                        "{} failed {size} random bytes: {}",
                        r.name,
                        r.details
                    );
                }
            }
        }
    }

    /// See [`MIN_ENTROPY_BYTES`].
    #[test]
    fn min_entropy_takes_enough_data_to_tell() {
        let least = MIN_ENTROPY_BYTES;
        assert!(min_entropy(&vec![7; least - 1]).is_inapplicable());
        // One value `most` times, and the others as evenly as can be.
        let data = |most: usize| -> Vec<u8> {
            (0..least)
                .map(|i| if i < most { 0 } else { 1 + (i % 255) as u8 })
                .collect()
        };
        // It fails data whose most common value is more than 2^-5.6 of it:
        // from 32 of 1536 bytes, where 6 are expected.
        assert!(min_entropy(&data(31)).passed);
        let failed = min_entropy(&data(32));
        assert!(!failed.passed && !failed.is_inapplicable());
        // That many of any one of 256 values: the sum of the binomial tail
        // from there on, times 256.
        let p: f64 = 1.0 / 256.0;
        let ln_choose = |k: usize| {
            ln_gamma(least as f64 + 1.0)
                - ln_gamma(k as f64 + 1.0)
                - ln_gamma((least - k) as f64 + 1.0)
        };
        let tail: f64 = (32..=least)
            .map(|k| (ln_choose(k) + k as f64 * p.ln() + (least - k) as f64 * (1.0 - p).ln()).exp())
            .sum();
        assert!(256.0 * tail < 2e-11, "{tail:e}");
    }

    /// See [`PERMUTATION_ENTROPY_BYTES`].
    #[test]
    fn permutation_entropy_takes_enough_data_to_tell() {
        let least = PERMUTATION_ENTROPY_BYTES;
        assert_eq!(least, 200);
        let mut rng = Xoshiro::new(0x9E);
        assert!(permutation_entropy(&rng.bytes(least - 1)).is_inapplicable());
        // It fails data whose patterns have 85% or less of the entropy that
        // 24 equally likely ones have. The lowest of these (0.947) is a
        // third of the way there.
        let lowest = (0..5_000)
            .map(|_| {
                let r = permutation_entropy(&rng.bytes(least));
                assert!(r.passed && !r.is_inapplicable(), "{}", r.details);
                r.statistic
            })
            .fold(1.0, f64::min);
        assert!(lowest > 0.93, "{lowest}");
        // Values that only ever rise have one pattern between them.
        let rising: Vec<u8> = (0..least).map(|i| i as u8).collect();
        let failed = permutation_entropy(&rising);
        assert!(!failed.passed && !failed.is_inapplicable());
        assert_eq!(failed.statistic, 0.0);
    }

    /// Every window of four bytes is counted, the last one too: `n - 3` of
    /// them in `n` bytes, so that no byte of the input is in none.
    #[test]
    fn permutation_entropy_counts_every_window() {
        for n in [200, 201, 250] {
            // Values that only ever rise have one pattern between them.
            let mut data: Vec<u8> = (0..n).map(|i| i as u8).collect();
            assert_eq!(permutation_entropy(&data).statistic, 0.0, "{n}");
            // With the last byte below the three before it, the last window
            // has another pattern, and no other window has that byte.
            data[n - 1] = 0;
            let windows = (n - 3) as f64;
            let (most, one) = ((windows - 1.0) / windows, 1.0 / windows);
            let entropy = -(most * most.log2() + one * one.log2());
            let r = permutation_entropy(&data);
            assert!(
                (r.statistic - entropy / 24f64.log2()).abs() < 1e-12,
                "{n}: {}",
                r.details
            );
        }
    }

    /// A NaN stays one until it is a result, where it fails (see
    /// [`at_most_one`]).
    #[test]
    fn a_p_value_that_cannot_be_computed_fails() {
        let nan = f64::NAN;
        assert_eq!((nan.min(1.0), nan.max(0.0)), (1.0, 0.0));
        assert!(at_most_one(nan).is_nan());
        assert!(smaller_p(nan, 0.5).is_nan() && smaller_p(0.5, nan).is_nan());
        assert!(non_negative(nan).is_nan());
        // Anything else is as `min` and `max` have it.
        for x in [-1.0, -1e-300, 0.0, 1e-300, 0.3, 1.0, 1.5, f64::INFINITY] {
            assert_eq!(at_most_one(x), x.min(1.0), "{x}");
            assert_eq!(non_negative(x), x.max(0.0), "{x}");
            assert_eq!(smaller_p(x, 0.3), x.min(0.3), "{x}");
            assert_eq!(smaller_p(0.3, x), x.min(0.3), "{x}");
        }
        assert!(non_negative(-0.0).is_sign_positive());

        // A NaN also passes through what the tests' p-values go through.
        assert!(two_sided_p(nan).is_nan());
        assert!(bonferroni(nan, 8).is_nan());
        assert!(skewed_two_sided_p(nan, 0.3).is_nan());
        assert!(skewed_two_sided_p(1.0, nan).is_nan());
        assert!(maurer_p(nan, 1000.0).is_nan());
        assert!(binomial_two_sided_p(60, 100, nan).is_nan());
        assert!(saddlepoint_tail(nan, 1.0).is_nan());
        assert!(flatness_p(nan, 512.0).0.is_nan());
        // One table for each route to a p-value in `g_test_p`: exact (1771
        // outcomes), saddlepoint (a cell that expects 10 counts) and
        // chi-squared.
        let sparse = [0.0001, 0.0099, 0.09, 0.9];
        assert!(100_000.0 * sparse[0] < SPARSE_CELL);
        for (n, probs) in [(20, [0.25; 4]), (100_000, sparse), (100_000, [0.25; 4])] {
            let (g, p) = g_test_p(nan, n, &probs);
            assert!(g.is_nan() && p.is_nan(), "{n} counts in {probs:?}");
        }
        assert_eq!(g_statistic(&[5, 5, 5, 5], &[0.25; 4]), 0.0);
        assert!(g_statistic(&[5, 5, 5, 5], &[0.25, 0.25, 0.25, nan]).is_nan());
        assert!(g_test(&[5, 5, 5, 5], &[0.25, 0.25, 0.25, nan]).1.is_nan());

        let failed = from_p("Test", nan, 0.0, String::new());
        assert!(!failed.passed);
        assert_eq!((failed.p_value, failed.grade), (Some(0.0), 'F'));
        assert!(!TestResult::pass_from_p(Some(nan), 0.01));
        assert_eq!(TestResult::grade_from_p(Some(nan)), 'F');
    }

    /// Small inputs, including the smallest some tests accept, where their
    /// approximations are weakest.
    #[test]
    fn calibrated_on_small_inputs() {
        let trials = 5_000;
        for size in [100usize, 256, 500, 555, 1_000] {
            let mut rng = Xoshiro::new(0x5A11 + size as u64);
            let mut ran = [0u32; 31];
            let mut fails = [0u32; 31];
            let mut names = Vec::new();
            for _ in 0..trials {
                let results = run_all_tests(&rng.bytes(size));
                for (i, r) in results.iter().enumerate() {
                    if !r.is_inapplicable() {
                        ran[i] += 1;
                        fails[i] += u32::from(!r.passed);
                    }
                }
                if names.is_empty() {
                    names = results.into_iter().map(|r| r.name).collect();
                }
            }
            for i in 0..31 {
                // Binomial(5000, 0.01): mean 50, standard deviation 7; a 2%
                // failure rate averages 100.
                assert!(
                    fails[i] <= 80,
                    "{} failed {}/{} random {size}-byte inputs",
                    names[i],
                    fails[i],
                    ran[i]
                );
            }
        }
    }

    #[test]
    fn calibrated_on_random_data() {
        let mut rng = Xoshiro::new(0x5EED);
        let trials = 300;
        let results: Vec<Vec<TestResult>> = (0..trials)
            .map(|_| run_all_tests(&rng.bytes(16_000)))
            .collect();
        for i in 0..results[0].len() {
            let applicable: Vec<&TestResult> = results
                .iter()
                .map(|r| &r[i])
                .filter(|r| !r.is_inapplicable())
                .collect();
            let fails = applicable.iter().filter(|r| !r.passed).count();
            // Binomial(300, 0.01): mean 3, P(> 11) ~ 1e-4.
            assert!(
                fails <= 11,
                "{} failed {fails}/{} random samples",
                results[0][i].name,
                applicable.len()
            );
        }
        let big: Vec<TestResult> = run_all_tests(&rng.bytes(125_000));
        let failed: Vec<&str> = big
            .iter()
            .filter(|r| !r.passed && !r.is_inapplicable())
            .map(|r| r.name.as_str())
            .collect();
        assert!(
            failed.len() <= 2,
            "too many failures on 125 kB of random data: {failed:?}"
        );
    }

    #[test]
    fn fixed_tests_detect_defects() {
        let mut rng = Xoshiro::new(42);
        let n = 125_000;
        let random = rng.bytes(n);
        let check = |label: &str, test: fn(&[u8]) -> TestResult, bad: &[u8]| {
            let good = test(&random);
            assert!(good.passed, "{label}: random data failed: {good:?}");
            let r = test(bad);
            assert!(!r.passed, "{label}: defect not detected: {r:?}");
        };

        // Sticky bits (P(flip) = 0.45): too few runs, but balanced.
        let mut bit = 0u8;
        let sticky: Vec<u8> = (0..n)
            .map(|_| {
                let mut byte = 0u8;
                for _ in 0..8 {
                    if rng.next_u64() % 100 < 45 {
                        bit ^= 1;
                    }
                    byte = (byte << 1) | bit;
                }
                byte
            })
            .collect();
        check("runs", runs_test, &sticky);

        // 32-bit maximal LFSR.
        let mut state = 0xACE1_u32;
        let lfsr: Vec<u8> = (0..n)
            .map(|_| {
                let mut byte = 0u8;
                for _ in 0..8 {
                    let b = ((state >> 31) ^ (state >> 21) ^ (state >> 1) ^ state) & 1;
                    state = (state << 1) | b;
                    byte = (byte << 1) | b as u8;
                }
                byte
            })
            .collect();
        check("linear complexity", linear_complexity, &lfsr);

        // Every 4th byte repeats the previous one: lag-1 correlation (in part).
        let mut lagged = random.clone();
        for i in (4..n).step_by(4) {
            lagged[i] = lagged[i - 1];
        }
        check("autocorrelation", autocorrelation, &lagged);
        check("lag-n", lag_n_correlation, &lagged);

        // Biased distribution: product of two uniform bytes.
        let skewed: Vec<u8> = random
            .chunks(2)
            .flat_map(|c| {
                let v = ((c[0] as u16 * c[1] as u16) >> 8) as u8;
                [v, c[0]]
            })
            .collect();
        check("ks", ks_test, &skewed);
        check("anderson-darling", anderson_darling, &skewed);
        check("mean & variance", mean_variance, &skewed);
        check("monte carlo pi", monte_carlo_pi, &skewed);

        // Low bits stuck at zero: spacings collide far more than they should.
        let coarse: Vec<u8> = random
            .iter()
            .enumerate()
            .map(|(i, &b)| if i % 3 == 2 { b & 0xF0 } else { b })
            .collect();
        check("birthday spacing", birthday_spacing, &coarse);

        let periodic: Vec<u8> = random
            .iter()
            .enumerate()
            .map(|(i, &b)| (b / 2).wrapping_add(if i % 16 < 8 { 0 } else { 128 }))
            .collect();
        check("spectral flatness", spectral_flatness, &periodic);

        // Overlapping 1111 too common: bytes with bits OR-ed toward ones.
        let ones: Vec<u8> = random
            .chunks(2)
            .flat_map(|c| [c[0] | (c[1] & 0x11), c[1]])
            .collect();
        check("overlapping template", overlapping_template, &ones);
        check("cusum", cusum_test, &ones);
        check("maurer", maurers_universal, &lfsr_like_repeats(&random));
    }

    /// `random` with every eighth byte zeroed, so that 6-bit blocks repeat
    /// more often than chance.
    fn lfsr_like_repeats(random: &[u8]) -> Vec<u8> {
        random
            .iter()
            .enumerate()
            .map(|(i, &b)| if i % 8 == 0 { 0 } else { b })
            .collect()
    }

    fn os_random(n: usize) -> Vec<u8> {
        let mut v = vec![0u8; n];
        getrandom::fill(&mut v).unwrap();
        v
    }

    /// Prints each test's false-failure rate (p < 0.01, nominally 1%) on OS
    /// randomness at several sample sizes, on all CPUs. To run it, see
    /// "Calibration" in the README.
    ///
    /// The sizes include the smallest each test accepts (all but 1000, 4000
    /// and 16000 below), where its approximations are weakest.
    /// `CALIBRATION_TRIALS` sets the trials per size (default 20,000: a
    /// standard error of 0.07% on each rate, in a few minutes).
    #[test]
    #[ignore]
    fn calibration_table() {
        let sizes = [
            8usize, 13, 16, 20, 32, 50, 100, 125, 160, 200, 256, 320, 500, 555, 800, 1_000, 1_536,
            4_000, 4_864, 12_500, 16_000, 125_000,
        ];
        let trials: usize = std::env::var("CALIBRATION_TRIALS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(20_000);
        let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
        let mut names: Vec<String> = Vec::new();
        let mut rates: Vec<Vec<String>> = Vec::new();
        for &size in &sizes {
            // (ran, failed) per test, summed over the threads.
            let mut counts = vec![(0usize, 0usize); 31];
            std::thread::scope(|scope| {
                let handles: Vec<_> = (0..threads)
                    .map(|t| {
                        let share = trials / threads + usize::from(t < trials % threads);
                        scope.spawn(move || {
                            let mut counts = vec![(0usize, 0usize); 31];
                            let mut names = Vec::new();
                            for _ in 0..share {
                                let results = run_all_tests(&os_random(size));
                                for (count, r) in counts.iter_mut().zip(&results) {
                                    if !r.is_inapplicable() {
                                        count.0 += 1;
                                        count.1 += usize::from(!r.passed);
                                    }
                                }
                                if names.is_empty() {
                                    names = results.into_iter().map(|r| r.name).collect();
                                }
                            }
                            (counts, names)
                        })
                    })
                    .collect();
                for handle in handles {
                    let (thread_counts, thread_names) = handle.join().unwrap();
                    for (total, count) in counts.iter_mut().zip(thread_counts) {
                        total.0 += count.0;
                        total.1 += count.1;
                    }
                    if names.is_empty() {
                        names = thread_names;
                    }
                }
            });
            rates.resize(counts.len(), Vec::new());
            for (cells, (ran, failed)) in rates.iter_mut().zip(counts) {
                cells.push(if ran == 0 {
                    "-".to_string()
                } else {
                    format!("{:.2}%", failed as f64 / ran as f64 * 100.0)
                });
            }
        }
        eprintln!("false-failure rates on random data, {trials} trials per size");
        // Two tables of 11 sizes, to fit a terminal.
        let half = sizes.len().div_ceil(2);
        for columns in [0..half, half..sizes.len()] {
            eprintln!(
                "\n{:<26}{}",
                "bytes",
                sizes[columns.clone()]
                    .iter()
                    .map(|s| format!("{s:>8}"))
                    .collect::<String>()
            );
            for (name, cells) in names.iter().zip(&rates) {
                eprintln!(
                    "{name:<26}{}",
                    cells[columns.clone()]
                        .iter()
                        .map(|c| format!("{c:>8}"))
                        .collect::<String>()
                );
            }
        }
    }

    fn chacha_block(state: &[u32; 16], rounds: usize) -> [u8; 64] {
        let mut x = *state;
        macro_rules! quarter_round {
            ($a:expr, $b:expr, $c:expr, $d:expr) => {
                x[$a] = x[$a].wrapping_add(x[$b]);
                x[$d] = (x[$d] ^ x[$a]).rotate_left(16);
                x[$c] = x[$c].wrapping_add(x[$d]);
                x[$b] = (x[$b] ^ x[$c]).rotate_left(12);
                x[$a] = x[$a].wrapping_add(x[$b]);
                x[$d] = (x[$d] ^ x[$a]).rotate_left(8);
                x[$c] = x[$c].wrapping_add(x[$d]);
                x[$b] = (x[$b] ^ x[$c]).rotate_left(7);
            };
        }
        for _ in 0..rounds / 2 {
            quarter_round!(0, 4, 8, 12);
            quarter_round!(1, 5, 9, 13);
            quarter_round!(2, 6, 10, 14);
            quarter_round!(3, 7, 11, 15);
            quarter_round!(0, 5, 10, 15);
            quarter_round!(1, 6, 11, 12);
            quarter_round!(2, 7, 8, 13);
            quarter_round!(3, 4, 9, 14);
        }
        let mut block = [0u8; 64];
        for ((out, word), start) in block.as_chunks_mut::<4>().0.iter_mut().zip(x).zip(state) {
            *out = word.wrapping_add(*start).to_le_bytes();
        }
        block
    }

    /// ChaCha12 keystream keyed from the OS: reference random data that is
    /// beyond suspicion (unlike a small PRNG) and fast enough for billions
    /// of trials (unlike the OS generator).
    struct ChaCha {
        state: [u32; 16],
        block: [u8; 64],
        used: usize,
    }

    impl ChaCha {
        fn from_os() -> Self {
            let mut state = [
                0x6170_7865,
                0x3320_646e,
                0x7962_2d32,
                0x6b20_6574,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
            ];
            // A random key and 64-bit nonce; the 64-bit block counter
            // between them starts at zero.
            for i in (4..12).chain(14..16) {
                let mut bytes = [0u8; 4];
                getrandom::fill(&mut bytes).unwrap();
                state[i] = u32::from_le_bytes(bytes);
            }
            ChaCha {
                state,
                block: [0; 64],
                used: 64,
            }
        }

        fn fill(&mut self, mut out: &mut [u8]) {
            while !out.is_empty() {
                if self.used == 64 {
                    self.block = chacha_block(&self.state, 12);
                    let counter = (self.state[12] as u64 | (self.state[13] as u64) << 32) + 1;
                    self.state[12] = counter as u32;
                    self.state[13] = (counter >> 32) as u32;
                    self.used = 0;
                }
                let n = out.len().min(64 - self.used);
                out[..n].copy_from_slice(&self.block[self.used..self.used + n]);
                self.used += n;
                out = &mut out[n..];
            }
        }
    }

    #[test]
    fn chacha_matches_rfc_8439() {
        // RFC 8439 2.3.2: the ChaCha20 block function.
        let mut state = [
            0x6170_7865,
            0x3320_646e,
            0x7962_2d32,
            0x6b20_6574,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            1,
            0x0900_0000,
            0x4a00_0000,
            0,
        ];
        let key: Vec<u8> = (0..32).collect();
        for (word, bytes) in state[4..12].iter_mut().zip(key.as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*bytes);
        }
        let block = chacha_block(&state, 20);
        assert_eq!(block[..8], [0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15]);
        assert_eq!(
            block[56..],
            [0xcb, 0xd0, 0x83, 0xe8, 0xa2, 0x50, 0x3c, 0x4e]
        );
    }

    fn env_list(name: &str) -> Option<Vec<String>> {
        let value = std::env::var(name).ok()?;
        Some(
            value
                .split(',')
                .map(|item| item.trim().to_lowercase())
                .collect(),
        )
    }

    /// The levels of the calibration tables.
    const LEVELS: [f64; 10] = [0.5, 1e-1, 1e-2, 1e-3, 1e-4, 1e-5, 1e-6, 1e-7, 1e-8, 1e-9];

    /// On how many of `trials` random `size`-byte inputs `test` runs, and
    /// how many of them give it a p-value below each of the [`LEVELS`], on
    /// all CPUs. Stops early after `seconds`, if given.
    fn tail_counts(
        test: TestFn,
        size: usize,
        trials: u64,
        seconds: Option<f64>,
    ) -> (u64, [u64; 10]) {
        use std::sync::atomic::{AtomicU64, Ordering};
        let threads = std::env::var("TAIL_THREADS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get()));
        let claimed = AtomicU64::new(0);
        let start = std::time::Instant::now();
        // Trials are claimed in batches of about a megabyte.
        let batch = (1_000_000 / size.max(1)).clamp(1, 4096) as u64;
        let (mut ran, mut below) = (0, [0u64; 10]);
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..threads)
                .map(|_| {
                    scope.spawn(|| {
                        let mut rng = ChaCha::from_os();
                        let mut data = vec![0u8; size];
                        let (mut ran, mut below) = (0, [0u64; 10]);
                        loop {
                            let first = claimed.fetch_add(batch, Ordering::Relaxed);
                            let expired =
                                seconds.is_some_and(|s| start.elapsed().as_secs_f64() > s);
                            if first >= trials || expired {
                                break;
                            }
                            for _ in first..(first + batch).min(trials) {
                                rng.fill(&mut data);
                                let r = test(&data);
                                if r.is_inapplicable() {
                                    continue;
                                }
                                ran += 1;
                                // A result without a p-value is a failure.
                                let p = r.p_value.unwrap_or(0.0);
                                for (count, level) in below.iter_mut().zip(LEVELS) {
                                    *count += u64::from(p < level);
                                }
                            }
                        }
                        (ran, below)
                    })
                })
                .collect();
            for handle in handles {
                let (thread_ran, thread_below) = handle.join().unwrap();
                ran += thread_ran;
                for (total, count) in below.iter_mut().zip(thread_below) {
                    *total += count;
                }
            }
        });
        (ran, below)
    }

    /// The cells of one row of a calibration table: of `inputs` p-values on
    /// random data, the numbers `below` each of the `levels`, each as a ratio
    /// to how many should be. A ratio is followed by `!` if it is above 1.1
    /// by more than 4 standard errors, and replaced by the number itself
    /// (`n=3`) where fewer than 10 are expected.
    fn calibration_row(inputs: u64, levels: &[f64], below: &[u64]) -> String {
        levels
            .iter()
            .zip(below)
            .map(|(level, &count)| {
                let expected = inputs as f64 * level;
                let cell = if expected < 10.0 {
                    if count == 0 && expected < 0.5 {
                        String::new()
                    } else {
                        format!("n={count}")
                    }
                } else {
                    let ratio = count as f64 / expected;
                    let significant =
                        ratio > 1.1 && count as f64 - expected > 4.0 * expected.sqrt();
                    format!("{ratio:.2}{}", if significant { "!" } else { " " })
                };
                format!("{cell:>9}")
            })
            .collect()
    }

    fn calibration_header(levels: &[f64]) -> String {
        levels
            .iter()
            .map(|level| {
                format!(
                    "{:>9}",
                    if *level >= 0.1 {
                        format!("{level}")
                    } else {
                        format!("{level:e}")
                    }
                )
            })
            .collect()
    }

    /// Prints how often each test's p-value on random data falls below 0.5,
    /// 10^-1, 10^-2, ..., relative to how often it should (a ratio of 1 is
    /// perfect calibration, above 1 is too many false failures; see
    /// `calibration_row` for the notation). To run it, see "Calibration" in
    /// the README.
    ///
    /// `TAIL_TESTS` and `TAIL_SIZES` (comma-separated: parts of test names,
    /// sizes in bytes) choose what to measure, `TAIL_TRIALS` how many inputs
    /// per test and size (default 1,000,000), `TAIL_SECONDS` caps the time
    /// spent on each, and `TAIL_THREADS` the CPUs used.
    #[test]
    #[ignore]
    fn tail_calibration() {
        let wanted = env_list("TAIL_TESTS");
        let sizes: Vec<usize> = match env_list("TAIL_SIZES") {
            Some(sizes) => sizes
                .iter()
                .map(|s| s.parse().expect("TAIL_SIZES: a size in bytes"))
                .collect(),
            None => vec![
                13, 16, 20, 32, 50, 100, 128, 160, 200, 256, 320, 400, 500, 555, 800, 1_000, 1_536,
                2_000, 4_000, 4_864, 8_000, 12_500, 16_000, 32_000, 64_000, 125_000,
            ],
        };
        let number = |name: &str| std::env::var(name).ok().and_then(|s| s.parse::<f64>().ok());
        let trials = number("TAIL_TRIALS").unwrap_or(1e6) as u64;
        let seconds = number("TAIL_SECONDS");

        eprintln!("p-values below each level on random data, relative to the level");
        eprintln!(
            "{:<26}{:>8}{:>9}{}",
            "",
            "bytes",
            "inputs",
            calibration_header(&LEVELS)
        );
        for (name, test) in TESTS {
            if wanted
                .as_ref()
                .is_some_and(|w| !w.iter().any(|part| name.to_lowercase().contains(part)))
            {
                continue;
            }
            for &size in &sizes {
                // Skip the tests that can't run on this size, and those
                // that give no p-value.
                let mut probe = vec![0u8; size];
                ChaCha::from_os().fill(&mut probe);
                let probe = test(&probe);
                if probe.is_inapplicable() || probe.p_value.is_none() {
                    continue;
                }
                let (ran, below) = tail_counts(test, size, trials, seconds);
                if ran == 0 {
                    continue;
                }
                eprintln!(
                    "{name:<26}{size:>8}{:>9}{}",
                    format!("{:.1e}", ran as f64),
                    calibration_row(ran, &LEVELS, &below)
                );
            }
        }
    }

    #[test]
    fn binomial_tails_are_exact() {
        let close = |a: f64, b: f64| assert!((a / b - 1.0).abs() < 1e-9, "{a:e} vs {b:e}");
        // Exact values (big-integer arithmetic).
        close(binomial_upper_tail(60, 100, 0.5), 2.844396682049e-2);
        close(binomial_upper_tail(75, 100, 0.5), 2.818141017103e-7);
        close(binomial_upper_tail(90, 104, 0.5), 4.621215633158e-15);
        close(binomial_upper_tail(5300, 10_000, 0.5), 1.038016847960e-9);
        close(binomial_upper_tail(95, 100, PI / 4.0), 4.526917798201e-6);
        // Lower tails are upper tails of the complement.
        close(
            binomial_upper_tail(45, 100, 1.0 - PI / 4.0),
            1.288359203846e-7,
        );
        close(
            binomial_upper_tail(1300, 5000, 1.0 - PI / 4.0),
            1.228022362486e-14,
        );

        close(binomial_two_sided_p(75, 100, 0.5), 2.0 * 2.818141017103e-7);
        close(binomial_two_sided_p(25, 100, 0.5), 2.0 * 2.818141017103e-7);
        close(
            binomial_two_sided_p(55, 100, PI / 4.0),
            2.0 * 1.288359203846e-7,
        );
        assert_eq!(binomial_two_sided_p(50, 100, 0.5), 1.0);
        assert_eq!(binomial_upper_tail(101, 100, 0.5), 0.0);
        close(binomial_upper_tail(100, 100, 0.5), 0.5f64.powi(100));
    }

    #[test]
    fn runs_tails_are_exact() {
        // Every arrangement of 14 bits, by its numbers of ones and of runs.
        let n = 14u64;
        let mut arrangements = vec![vec![0u64; n as usize + 2]; n as usize + 1];
        for word in 0u32..1 << n {
            let runs = 1 + ((word ^ (word >> 1)) & ((1 << (n - 1)) - 1)).count_ones();
            arrangements[word.count_ones() as usize][runs as usize] += 1;
        }
        for ones in 1..n {
            let counts = &arrangements[ones as usize];
            let total: u64 = counts.iter().sum();
            for runs in 2..=n {
                if counts[runs as usize] == 0 {
                    continue;
                }
                let upper = counts[runs as usize..].iter().sum::<u64>() as f64 / total as f64;
                let lower = counts[..=runs as usize].iter().sum::<u64>() as f64 / total as f64;
                let (u, l) = (
                    runs_tail(runs, ones, n - ones, true),
                    runs_tail(runs, ones, n - ones, false),
                );
                assert!(
                    (u / upper - 1.0).abs() < 1e-10,
                    "{ones} ones, {runs} runs: {u} vs {upper}"
                );
                assert!(
                    (l / lower - 1.0).abs() < 1e-10,
                    "{ones} ones, {runs} runs: {l} vs {lower}"
                );
            }
        }
        // A million balanced bits: the number of runs is close to normal,
        // with mean n/2 + 1 and variance n/4. Five standard deviations out:
        let (ones, sd) = (500_000u64, 500.0);
        for (runs, upper) in [(502_501u64, true), (497_501, false)] {
            let z = (runs as f64 - 500_001.0).abs() - 0.5;
            let normal = 0.5 * erfc(z / sd / SQRT_2);
            let tail = runs_tail(runs, ones, ones, upper);
            assert!(
                (tail / normal - 1.0).abs() < 0.01,
                "{runs}: {tail:e} vs {normal:e}"
            );
        }
    }

    /// The exact probability of each count in `n` bits, by dynamic
    /// programming.
    fn pattern_count_distribution<const M: usize>(pattern: &PatternCount<M>, n: usize) -> Vec<f64> {
        // By count, then by state of the chain.
        let mut now = vec![[0.0f64; M]; n + 2];
        now[0][0] = 1.0;
        for _ in 0..n {
            let mut next = vec![[0.0f64; M]; n + 2];
            for (count, states) in now.iter().enumerate().take(n + 1) {
                for (state, &probability) in states.iter().enumerate() {
                    if probability > 0.0 {
                        for (to, occurrence) in pattern.step[state] {
                            next[count + usize::from(occurrence)][to] += 0.5 * probability;
                        }
                    }
                }
            }
            now = next;
        }
        now.iter().map(|states| states.iter().sum()).collect()
    }

    #[test]
    fn pattern_counts_match_their_exact_distribution() {
        let mut rng = Xoshiro::new(7);
        let tests: [(_, _, TestFn); 2] = [
            ([1u8, 1, 1, 1], true, overlapping_template),
            ([0, 0, 1, 1], false, non_overlapping_template),
        ];
        for (template, overlapping, test) in tests {
            let pattern = PatternCount::new(&template, overlapping);
            // The chain counts what the test counts.
            let data = rng.bytes(500);
            let mut state = 0;
            let mut count = 0;
            for bit in to_bits(&data) {
                let (next, occurrence) = pattern.step[state][bit as usize];
                state = next;
                count += u64::from(occurrence);
            }
            let details = test(&data).details;
            assert!(details.starts_with(&format!("count={count},")), "{details}");

            let n = 1000;
            let exact = pattern_count_distribution(&pattern, n);
            let exact_mean: f64 = exact.iter().enumerate().map(|(c, p)| c as f64 * p).sum();
            let exact_variance: f64 = exact
                .iter()
                .enumerate()
                .map(|(c, p)| (c as f64 - exact_mean).powi(2) * p)
                .sum();
            let (mean, variance) = pattern.moments(n as u64);
            assert!((mean - exact_mean).abs() < 1e-9 && (variance - exact_variance).abs() < 1e-9);
            assert!((mean - 997.0 / 16.0).abs() < 1e-9);

            let mut lower = 0.0;
            for count in 0..exact.len() {
                lower += exact[count];
                let upper: f64 = exact[count..].iter().rev().sum();
                let (truth, tail) = if count as f64 >= mean {
                    (upper, pattern.tail(n as u64, count as u64, true))
                } else {
                    (lower, pattern.tail(n as u64, count as u64, false))
                };
                // (Least accurate for next to no occurrences at all.)
                let tolerance = if truth > 1e-3 { 2e-3 } else { 3e-2 };
                if truth > 1e-13 {
                    assert!(
                        (tail / truth - 1.0).abs() < tolerance,
                        "{template:?}, {count} occurrences: {tail:e} vs {truth:e}"
                    );
                }
            }
            // No occurrence at all, and more than there is room for.
            assert!((pattern.tail(n as u64, 0, false) / exact[0] - 1.0).abs() < 1e-9);
            assert_eq!(pattern.two_sided_p(n as u64, 5000), 0.0);
        }
    }

    /// Exact P(p < 10^-k) / 10^-k, k = 1..=10, of multinomial goodness-of-fit
    /// p-values, by enumerating every outcome of `n` draws.
    fn exact_multinomial_calibration(
        probs: &[f64],
        n: u64,
        p_value: &dyn Fn(&[u64]) -> f64,
    ) -> [f64; 10] {
        fn visit(
            probs: &[f64],
            cell: usize,
            left: u64,
            ln_prob: f64,
            counts: &mut Vec<u64>,
            p_value: &dyn Fn(&[u64]) -> f64,
            below: &mut [f64; 10],
        ) {
            if cell == probs.len() - 1 {
                counts[cell] = left;
                let ln_prob = ln_prob + left as f64 * probs[cell].ln()
                    - statrs::function::factorial::ln_factorial(left);
                let p = p_value(counts);
                for (k, total) in below.iter_mut().enumerate() {
                    if p < 10f64.powi(-(k as i32 + 1)) {
                        *total += ln_prob.exp();
                    }
                }
                return;
            }
            for count in 0..=left {
                counts[cell] = count;
                let ln_prob = ln_prob + count as f64 * probs[cell].ln()
                    - statrs::function::factorial::ln_factorial(count);
                visit(
                    probs,
                    cell + 1,
                    left - count,
                    ln_prob,
                    counts,
                    p_value,
                    below,
                );
            }
        }
        let mut below = [0.0; 10];
        let mut counts = vec![0; probs.len()];
        visit(
            probs,
            0,
            n,
            statrs::function::factorial::ln_factorial(n),
            &mut counts,
            p_value,
            &mut below,
        );
        for (k, total) in below.iter_mut().enumerate() {
            *total /= 10f64.powi(-(k as i32 + 1));
        }
        below
    }

    /// How many of `trials` random draws of `n` counts from the cell
    /// probabilities `probs` have a likelihood-ratio statistic of at least
    /// each of the `thresholds`, on all CPUs.
    fn multinomial_tail_counts(probs: &[f64], n: u64, trials: u64, thresholds: &[f64]) -> Vec<u64> {
        let threads = std::thread::available_parallelism().map_or(1, |n| n.get()) as u64;
        // Cumulative probabilities, as bounds for 32-bit words.
        let mut sum = 0.0;
        let bounds: Vec<u32> = probs[..probs.len() - 1]
            .iter()
            .map(|p| {
                sum += p;
                (sum * 4_294_967_296.0) as u32
            })
            .collect();
        let mut reached = vec![0u64; thresholds.len()];
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..threads)
                .map(|t| {
                    let bounds = &bounds;
                    scope.spawn(move || {
                        let mut rng = ChaCha::from_os();
                        let mut words = vec![0u8; 4 * n as usize];
                        let mut reached = vec![0u64; thresholds.len()];
                        let mut counts = vec![0u64; probs.len()];
                        for _ in 0..trials / threads + u64::from(t < trials % threads) {
                            rng.fill(&mut words);
                            counts.fill(0);
                            for word in words.as_chunks::<4>().0 {
                                let word = u32::from_le_bytes(*word);
                                counts[bounds.iter().filter(|&&bound| word >= bound).count()] += 1;
                            }
                            let g = g_statistic(&counts, probs);
                            for (count, threshold) in reached.iter_mut().zip(thresholds) {
                                *count += u64::from(g >= *threshold);
                            }
                        }
                        reached
                    })
                })
                .collect();
            for handle in handles {
                for (total, count) in reached.iter_mut().zip(handle.join().unwrap()) {
                    *total += count;
                }
            }
        });
        reached
    }

    fn excursion_probs(x: i64) -> [f64; 6] {
        let a = 1.0 / (2.0 * x.unsigned_abs() as f64);
        std::array::from_fn(|k| match k {
            0 => 1.0 - a,
            5 => a * (1.0 - a).powi(4),
            k => a * a * (1.0 - a).powi(k as i32 - 1),
        })
    }

    /// Like `tail_calibration`, for [`g_test`] alone on the sparse tables of
    /// the linear complexity and random excursions tests, by drawing the
    /// counts directly (which is far faster than running the tests).
    /// `TAIL_TRIALS` sets the number of draws of a table of 200 counts
    /// (default 10,000,000); larger tables get proportionally fewer.
    #[test]
    #[ignore]
    fn g_test_calibration() {
        let trials = std::env::var("TAIL_TRIALS")
            .ok()
            .and_then(|s| s.parse::<f64>().ok())
            .unwrap_or(1e7) as u64;
        let complexity = [
            1.0 / 96.0,
            1.0 / 32.0,
            1.0 / 8.0,
            1.0 / 2.0,
            1.0 / 4.0,
            1.0 / 16.0,
            1.0 / 48.0,
        ];
        let tables: Vec<(String, Vec<f64>, u64)> = [200u64, 250, 400, 1000, 2000]
            .iter()
            .map(|&n| {
                (
                    format!("linear complexity, {n} blocks"),
                    complexity.to_vec(),
                    n,
                )
            })
            .chain(
                [(1i64, 500u64), (4, 500), (4, 1000), (4, 3000)]
                    .iter()
                    .map(|&(x, n)| {
                        (
                            format!("excursions, x={x}, {n} cycles"),
                            excursion_probs(x).to_vec(),
                            n,
                        )
                    }),
            )
            .collect();
        eprintln!("{:<34}{:>9}{}", "", "draws", calibration_header(&LEVELS));
        for (label, probs, n) in tables {
            // The statistic whose p-value is each level, by bisection: the
            // p-value only decreases as the statistic grows.
            let thresholds: Vec<f64> = LEVELS
                .iter()
                .map(|&level| {
                    let (mut low, mut high) = (0.0, 1000.0);
                    for _ in 0..60 {
                        let middle = (low + high) / 2.0;
                        if g_test_p(middle, n, &probs).1 < level {
                            high = middle;
                        } else {
                            low = middle;
                        }
                    }
                    high
                })
                .collect();
            let trials = (trials * 200 / n).max(1);
            let reached = multinomial_tail_counts(&probs, n, trials, &thresholds);
            eprintln!(
                "{label:<34}{:>9}{}",
                format!("{:.1e}", trials as f64),
                calibration_row(trials, &LEVELS, &reached)
            );
        }
    }

    /// Mean, variance, skewness and excess kurtosis of `value` over `trials`
    /// random `size`-byte inputs, on all CPUs.
    fn moments_of(value: &(dyn Fn(&[u8]) -> f64 + Sync), size: usize, trials: u64) -> [f64; 4] {
        let threads = std::thread::available_parallelism().map_or(1, |n| n.get()) as u64;
        let mut sums = [0.0f64; 5];
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..threads)
                .map(|t| {
                    scope.spawn(move || {
                        let mut rng = ChaCha::from_os();
                        let mut data = vec![0u8; size];
                        let mut sums = [0.0f64; 5];
                        for _ in 0..trials / threads + u64::from(t < trials % threads) {
                            rng.fill(&mut data);
                            let v = value(&data);
                            for (power, sum) in sums.iter_mut().enumerate() {
                                *sum += v.powi(power as i32);
                            }
                        }
                        sums
                    })
                })
                .collect();
            for handle in handles {
                for (total, sum) in sums.iter_mut().zip(handle.join().unwrap()) {
                    *total += sum;
                }
            }
        });
        let [n, s1, s2, s3, s4] = sums;
        let (m1, m2, m3, m4) = (s1 / n, s2 / n, s3 / n, s4 / n);
        let variance = m2 - m1 * m1;
        let third = m3 - 3.0 * m1 * m2 + 2.0 * m1.powi(3);
        let fourth = m4 - 4.0 * m1 * m3 + 6.0 * m1 * m1 * m2 - 3.0 * m1.powi(4);
        [
            m1,
            variance,
            third / variance.powf(1.5),
            fourth / (variance * variance) - 3.0,
        ]
    }

    /// Prints the moments of Maurer's statistic on random data of several
    /// sizes, which is where the skewness in `maurer_p` comes from. To run
    /// it, see "Calibration" in the README.
    ///
    /// The statistic is taken in standard deviations from its mean, so its
    /// mean should be 0 and its variance 1 (it is less for under 700 bytes,
    /// where the formula for the variance overshoots). `TAIL_TRIALS` sets
    /// the number of inputs per size (default 10^8: 15 minutes or so).
    #[test]
    #[ignore]
    fn maurer_skewness() {
        let trials = std::env::var("TAIL_TRIALS")
            .ok()
            .and_then(|s| s.parse::<f64>().ok())
            .unwrap_or(1e8) as u64;
        for size in [555usize, 600, 700, 800, 1000, 1500, 2000, 4000, 16000] {
            let k = (size * 8 / 6 - 640) as f64;
            let sigma = ((0.3489769 + 0.3941338 * 64.0 / k) * 2.954 / k).sqrt();
            let [mean, variance, skewness, kurtosis] = moments_of(
                &|data| (maurers_universal(data).statistic - 5.2177052) / sigma,
                size,
                trials,
            );
            let assumed = (2.054 - 67.4 / k - 620.0 / (k * k)) / k.sqrt();
            eprintln!(
                "{size} bytes, K = {k}: mean {mean:.5}, variance {variance:.5}, skewness {skewness:.5} \
                 (assumed: {:.5}), excess kurtosis {kurtosis:.5} (of the gamma distribution: {:.5})",
                -assumed,
                1.5 * assumed * assumed
            );
        }
    }

    /// No test panics, or gives a p-value outside 0 to 1, on data that is as
    /// far from random as it gets, of any size.
    #[test]
    fn degenerate_data_is_handled() {
        let mut rng = Xoshiro::new(0xDE);
        let random = rng.bytes(12_500);
        type Pattern<'a> = Box<dyn Fn(usize) -> u8 + 'a>;
        let patterns: [(&str, Pattern); 10] = [
            ("zeros", Box::new(|_| 0x00)),
            ("ones", Box::new(|_| 0xff)),
            ("alternating bits", Box::new(|_| 0x55)),
            ("alternating nibbles", Box::new(|_| 0x0f)),
            (
                "alternating bytes",
                Box::new(|i| if i % 2 == 0 { 0x00 } else { 0xff }),
            ),
            ("counter", Box::new(|i| i as u8)),
            ("one spike", Box::new(|i| if i == 7 { 0xff } else { 0x00 })),
            (
                "one zero bit",
                Box::new(|i| if i == 7 { 0xfe } else { 0xff }),
            ),
            (
                "two values",
                Box::new(|i| if random[i] < 128 { 0x00 } else { 0xff }),
            ),
            (
                "mostly one value",
                Box::new(|i| if random[i] < 250 { 0x07 } else { random[i] }),
            ),
        ];
        let sizes = (0..=64).chain([
            100, 128, 200, 256, 320, 500, 555, 800, 1_000, 1_536, 4_000, 4_864, 12_500,
        ]);
        for size in sizes {
            for (label, pattern) in &patterns {
                let data: Vec<u8> = (0..size).map(pattern).collect();
                // The panic says which test it was, and this what it was run
                // on.
                let results = std::panic::catch_unwind(|| run_all_tests(&data))
                    .unwrap_or_else(|_| panic!("a test panicked on {size} bytes of {label}"));
                for r in results {
                    assert!(
                        r.p_value.is_none_or(|p| (0.0..=1.0).contains(&p)),
                        "{size} bytes of {label}: {r:?}"
                    );
                }
            }
        }
    }

    /// Data that is all zeros or all ones is at the very edge of what every
    /// statistic can be, where approximations of their distributions break
    /// down: none of them may take it for the middle.
    #[test]
    fn constant_data_fails_every_test() {
        for value in [0x00, 0xff] {
            for size in [100, 1_000, 4_000, 125_000] {
                for r in run_all_tests(&vec![value; size]) {
                    assert!(
                        !r.passed && (r.is_inapplicable() || r.p_value.is_none_or(|p| p < 1e-6)),
                        "{size} bytes of {value:#04x}: {r:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn trigamma_values() {
        let close = |a: f64, b: f64| assert!((a / b - 1.0).abs() < 1e-12, "{a} vs {b}");
        close(trigamma(1.0), PI * PI / 6.0);
        close(trigamma(0.5), PI * PI / 2.0);
        close(trigamma(2.0), PI * PI / 6.0 - 1.0);
        close(trigamma(10.0), 0.105_166_335_681_685_75);
        close(trigamma(1e6), 1.000_000_500_000_166_7e-6);
    }

    /// The flatness of exponential variables (what the periodogram of white
    /// noise is) has the p-values that `flatness_p` gives it, on either
    /// side: with 40 bins its logarithm has a skewness of -0.43.
    #[test]
    fn flatness_distribution() {
        let mut rng = Xoshiro::new(11);
        let (bins, trials) = (40, 400_000);
        // [too peaky, too flat] p-values below 0.1, 0.01 and 0.001.
        let mut below = [[0u32; 3]; 2];
        for _ in 0..trials {
            let (mut sum, mut ln_sum) = (0.0, 0.0);
            for _ in 0..bins {
                let uniform = ((rng.next_u64() >> 11) as f64 + 0.5) / (1u64 << 53) as f64;
                let exponential = -uniform.ln();
                sum += exponential;
                ln_sum += exponential.ln();
            }
            let ln_flatness = ln_sum / bins as f64 - (sum / bins as f64).ln();
            let (p, z) = flatness_p(ln_flatness, bins as f64);
            for (count, level) in below[usize::from(z > 0.0)]
                .iter_mut()
                .zip([0.1, 0.01, 0.001])
            {
                *count += u32::from(p < level);
            }
        }
        for side in below {
            // Each side has half of each level: 20000, 2000 and 200 of them,
            // give or take four standard deviations.
            for (count, (low, high)) in
                side.into_iter()
                    .zip([(19_450, 20_550), (1_820, 2_180), (144, 256)])
            {
                assert!((low..=high).contains(&count), "{below:?}");
            }
        }
        // A z-test wouldn't do: 4.4 standard deviations are this unlikely.
        let variance = 40.0 * trigamma(1.0) - 1600.0 * trigamma(40.0);
        let mean = 40.0 * (digamma(1.0) - digamma(40.0));
        let ln_flatness = |z: f64| (mean + z * variance.sqrt()) / 40.0 + 40f64.ln();
        let (peaky, flat) = (
            flatness_p(ln_flatness(-4.4), 40.0).0,
            flatness_p(ln_flatness(4.4), 40.0).0,
        );
        assert!(
            peaky > 20.0 * two_sided_p(4.4) && flat < 0.05 * two_sided_p(4.4),
            "{peaky:e} {flat:e}"
        );

        assert!((ZERO_POWER - (2f64.ln() - 3.0 + PI / 2.0).exp() / 4.0).abs() < 1e-4);
        // 256 random bytes, changed (a few of them) so that their Fourier
        // sum at a quarter of the sampling frequency is zero: no reason to
        // fail them.
        let mut data = Xoshiro::new(5).bytes(256);
        let sums = |data: &[u8]| {
            data.as_chunks::<4>()
                .0
                .iter()
                .fold((0i32, 0i32), |(re, im), c| {
                    (
                        re + c[0] as i32 - c[2] as i32,
                        im + c[1] as i32 - c[3] as i32,
                    )
                })
        };
        let (mut re, mut im) = sums(&data);
        for chunk in data.as_chunks_mut::<4>().0 {
            for (sum, byte) in [(&mut re, 0), (&mut im, 1)] {
                let change = (*sum).clamp(chunk[byte] as i32 - 255, chunk[byte] as i32);
                chunk[byte] = (chunk[byte] as i32 - change) as u8;
                *sum -= change;
            }
        }
        assert_eq!(sums(&data), (0, 0));
        let r = spectral_flatness(&data);
        assert!(r.p_value.unwrap() > 1e-3, "{r:?}");
    }

    /// The moments that `correlation_p` goes by are those of the correlation
    /// coefficient over every way of pairing two sets of values.
    #[test]
    fn correlation_of_pairings() {
        let x = [3.0, 250.0, 17.0, 99.0, 180.0, 64.0];
        let mut y = [201.0, 5.0, 77.0, 140.0, 33.0, 254.0];
        let n = x.len();
        let deviations = |v: &[f64]| {
            let mean = v.iter().sum::<f64>() / v.len() as f64;
            v.iter().map(|a| a - mean).collect::<Vec<f64>>()
        };
        let (dx, dy) = (deviations(&x), deviations(&y));
        let sums = |d: &[f64], power: i32| d.iter().map(|a| a.powi(power)).sum::<f64>();
        let (squares, fourths) = ([sums(&dx, 2), sums(&dy, 2)], [sums(&dx, 4), sums(&dy, 4)]);

        // Every permutation of y (Heap's algorithm).
        let (mut second, mut fourth, mut pairings) = (0.0, 0.0, 0);
        let mut visit = |y: &[f64]| {
            let dy = deviations(y);
            let r = dx.iter().zip(&dy).map(|(a, b)| a * b).sum::<f64>()
                / (squares[0] * squares[1]).sqrt();
            second += r * r;
            fourth += r.powi(4);
            pairings += 1;
        };
        let mut counters = [0; 6];
        visit(&y);
        let mut i = 0;
        while i < n {
            if counters[i] < i {
                y.swap(if i % 2 == 0 { 0 } else { counters[i] }, i);
                visit(&y);
                counters[i] += 1;
                i = 0;
            } else {
                counters[i] = 0;
                i += 1;
            }
        }
        assert_eq!(pairings, 720);
        let (second, fourth) = (second / 720.0, fourth / 720.0);
        assert!((second - 1.0 / 5.0).abs() < 1e-12, "{second}");
        let pitman = pairing_fourth_moment(6.0, squares, fourths);
        assert!(
            (fourth / pitman - 1.0).abs() < 1e-12,
            "{fourth} vs {pitman}"
        );

        // With the fourth moments of normal data it is Student's t test.
        let n = 50.0;
        let normal = [n * 3.0 * (n - 1.0) / (n + 1.0); 2];
        assert!(
            (pairing_fourth_moment(n, [n; 2], normal) / (3.0 / (n * n - 1.0)) - 1.0).abs() < 1e-12
        );
        let students_t = |r: f64| {
            let t = r * ((n - 2.0) / (1.0 - r * r)).sqrt();
            2.0 * StudentsT::new(0.0, 1.0, n - 2.0).unwrap().sf(t)
        };
        for r in [0.05, 0.3, 0.6] {
            let p = correlation_p(r, n, [n; 2], normal);
            assert!((p / students_t(r) - 1.0).abs() < 1e-9, "{p}");
        }
        // Flatter distributions on both sides (uniform: 1.8 rather than 3):
        // heavier tails. One flat and one peaked: lighter.
        let (flat, peaked) = (n * 1.8, n * 6.0);
        let (both_flat, mixed) = (
            correlation_p(0.6, n, [n; 2], [flat; 2]) / students_t(0.6),
            correlation_p(0.6, n, [n; 2], [flat, peaked]) / students_t(0.6),
        );
        assert!(both_flat > 1.05 && mixed < 0.95, "{both_flat} {mixed}");
    }

    #[test]
    fn maurer_p_values() {
        // Over many blocks the statistic is normal.
        for z in [-5.0, -2.0, 0.5, 3.0, 6.0] {
            let p = maurer_p(z, 1e9);
            assert!((p / two_sided_p(z) - 1.0).abs() < 5e-3, "{z}: {p:e}");
        }
        // Over few it has a long lower tail and a short upper one.
        let (low, high, normal) = (
            maurer_p(-4.0, 500.0),
            maurer_p(4.0, 500.0),
            two_sided_p(4.0),
        );
        assert!(
            low > 2.0 * normal && high < 0.5 * normal,
            "{low:e} {high:e} {normal:e}"
        );
        // Its two sides are the two tails of one distribution.
        let k = 500.0f64;
        let skewness = (2.054 - 67.4 / k - 620.0 / (k * k)) / k.sqrt();
        let shape = 4.0 / (skewness * skewness);
        for z in [-3.0, -1.0, 1.0, 3.0] {
            let other_tail = if z < 0.0 {
                gamma_lr(shape, shape - z * shape.sqrt())
            } else {
                gamma_ur(shape, shape - z * shape.sqrt())
            };
            assert!((maurer_p(z, k) / 2.0 + other_tail - 1.0).abs() < 1e-12);
        }
        assert_eq!(maurer_p(1000.0, 500.0), 0.0);
        assert!(maurer_p(-1000.0, 500.0) < 1e-300);
    }

    /// What NIST's serial test makes of a long run: see `serial_test`.
    #[test]
    fn serial_test_takes_a_run_for_what_it_is() {
        // 13 random bytes with 40 zero bits in a row, which 3 in 10^11
        // random inputs have. NIST's statistic is 100 for the first of the
        // two tests (p = 5e-18), from the context 000 alone.
        let mut data = Xoshiro::new(21).bytes(13);
        data[4..9].fill(0);
        let r = serial_test(&data);
        let p = r.p_value.unwrap();
        assert!(!r.passed && p > 3e-11, "{r:?}");

        // Each 4-bit pattern equally often (a de Bruijn sequence, over and
        // over): nothing to tell from random data, by these two tests.
        let even = [0x09, 0xaf].repeat(25);
        for test in [serial_test, approximate_entropy] {
            let r = test(&even);
            assert!(r.statistic.abs() < 1e-9 && r.p_value == Some(1.0), "{r:?}");
        }
        // After 000, a one follows 60% of the time.
        let mut rng = Xoshiro::new(22);
        let mut bits: Vec<u8> = Vec::new();
        while bits.len() < 8000 {
            let random = (rng.next_u64() & 1) as u8;
            let biased = u8::from(rng.next_u64() % 10 < 6);
            bits.push(if bits.ends_with(&[0, 0, 0]) {
                biased
            } else {
                random
            });
        }
        let data: Vec<u8> = bits
            .chunks(8)
            .map(|b| b.iter().fold(0, |acc, &bit| (acc << 1) | bit))
            .collect();
        for test in [serial_test, approximate_entropy] {
            let r = test(&data);
            assert!(!r.passed, "{r:?}");
        }
    }

    #[test]
    fn cusum_p_values_reach_far() {
        // 8000 bits: ones up to a sum of `reach`, then 0101... to the end.
        let walk = |reach: usize| -> Vec<u8> {
            let bits: Vec<u8> = (0..8000)
                .map(|i| u8::from(i < reach || (i - reach) % 2 == 1))
                .collect();
            bits.chunks(8)
                .map(|b| b.iter().fold(0, |acc, &bit| (acc << 1) | bit))
                .collect()
        };
        let p = |reach: usize| {
            let r = cusum_test(&walk(reach));
            assert_eq!(r.statistic, reach as f64);
            r.p_value.unwrap()
        };
        // Either side of sqrt(8000) = 89.4, where the formula changes:
        // 4 (Q(a) - Q(3a) + Q(5a) - ...) for a = reach / sqrt(8000).
        let tails = |a: f64| -> f64 {
            (0..40)
                .map(|j| 2.0 * (1.0 - 2.0 * (j % 2) as f64) * erfc((2 * j + 1) as f64 * a / SQRT_2))
                .sum()
        };
        for reach in [40, 89, 90, 200] {
            let expected = tails(reach as f64 / 8000f64.sqrt());
            assert!(
                (p(reach) / expected - 1.0).abs() < 1e-9,
                "{reach}: {} vs {expected}",
                p(reach)
            );
        }
        // Ten standard deviations: 4 Q(10.06) = 1.6e-23, not zero.
        let far = p(900);
        assert!(
            (far / tails(900.0 / 8000f64.sqrt()) - 1.0).abs() < 1e-9,
            "{far:e}"
        );
        assert!((1.5e-23..1.7e-23).contains(&far), "{far:e}");
    }
}
