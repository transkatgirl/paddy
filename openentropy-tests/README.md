# openentropy-tests (paddy fork)

Statistical randomness test battery, forked from
[openentropy-tests 0.12.3](https://github.com/amenti-labs/openentropy) (MIT,
Amenti Labs) to fix calibration bugs. The order of the 31 tests and their
names are unchanged, and so is the public API, apart from a method added to
`TestResult` and a panic that `run_all_tests` no longer catches (see
[Smaller changes](#smaller-changes)).

Upstream, several tests failed genuinely random data far more often than
their nominal 1% (`p < 0.01`), and a few could never fail at all. This fork
fixes them so that a p-value means what it says: on random data, a test's
p-values are below any level about as often as that level, and never much
more often, whether the level is 0.1 or 10⁻⁷, at every sample size where
the test runs. The measurements are under [Calibration](#calibration).

That takes more than getting the 1% right. A statistic that is only roughly
normal or chi-squared can fail 1% of random data, as it should, and still
give p < 10⁻⁶ ten times too often: an approximation's relative error grows
the further out it is used. And far out is where a caller's threshold has to
be if it tests many samples, or can't afford false alarms. So wherever a
statistic has a distribution of its own that can be computed, the p-value
comes from that distribution rather than from the normal or chi-squared one
that it tends to:

- **exactly**, for counts (binomial), for the number of runs, and for tables
  of counts that can only come out in a few million ways;
- **by saddlepoint approximation**, which stays within a few percent however
  far out, where there is a generating function but no closed form: the
  template counts, the spectral flatness, and tables of counts whose cells
  expect too few for chi-squared;
- **as a gamma distribution with the statistic's skewness**, where there is
  neither: Maurer's statistic, and a sample variance;
- **on normal scores** for the Serial Correlation and Cross-Correlation
  tests, since the distribution of a correlation is only known for normal
  data.

## Changes

| Test | Problem (upstream's, or the formula's) | Fix |
| --- | --- | --- |
| Monobit Frequency | Normal approximation of a count, which moves in steps: 0.6 to 1.26 times as many p-values below a level as there should be, depending on the size | Exact binomial test |
| Byte Frequency | Pearson's χ² with few bytes per value: p < 10⁻⁶ 5 times too often on 256 bytes, 1.8 times on 1000 | G-test, from G's own distribution where a value is expected fewer than 100 times |
| Runs Test | Divided by √2 twice: p-values far too large. NIST's frequency pre-test fails 6.3·10⁻⁵ of random data whatever its runs (with p = 0) | The exact distribution of the number of runs given the number of ones; no pre-test |
| Longest Run of Ones | Rounded probabilities; Pearson's χ² on few blocks (p < 10⁻⁷ 5 times too often with 20) | Exact probabilities; G-test, exact for up to 206 blocks |
| Serial Test | Smaller of two p-values taken without correction (~2% false failures). Statistic inflated by long runs: p < 10⁻⁷ 220 times too often on 13 bytes, 3 times on 400. Only the first 20,000 bits tested | Bonferroni; divides by each context's actual count, not its expected one; all the bits |
| Approximate Entropy | χ² approximation used on as few as 64 bits (1.8%). Statistic 4/n too large: p < 10⁻⁶ 1.3 times too often on 50 bytes. Only the first 20,000 bits tested | Requires ≥ 400 bits; Williams' correction; all the bits |
| DFT Spectral | NIST's variance is too small (1.2–1.3%), and the peak count is coarse on small inputs (0.3–2.2% depending on the size) | Variance n·0.95·0.05/3.8; continuity correction |
| Spectral Flatness | Thresholds assumed flatness 1.0 for white noise (it's e^-γ ≈ 0.56); no p-value | Two-sided p-value from the flatness' own distribution |
| Shannon Entropy | Random data can't reach the threshold in fewer than ~200 bytes (100% at 16–128 bytes) | Requires ≥ 256 bytes |
| Min-Entropy | 14% false failures on 256-byte inputs, and still 1 in 3,500,000 on 1000 bytes | Requires ≥ 1536 bytes |
| Permutation Entropy | Random data can't reach the threshold in fewer than ~50 bytes (38% at 32 bytes), and 1 random input in 800,000 still falls below it at 100 bytes | Requires ≥ 200 bytes |
| Autocorrelation | Loose Poisson approximation of a threshold count | Portmanteau test of the partial autocorrelations at lags 1–min(50, n/100) (Monti 1994) |
| Serial Correlation | z-test of a correlation, which is bounded and far from normal on small inputs (11% of 20-byte inputs had p < 0.1) | Correlation of normal scores; beta distribution with its exact mean and variance |
| Lag-N Correlation | Fixed 2/√n threshold on the max of 6 lags (24% false failures) | Per-lag z-tests, Šidák-corrected |
| Cross-Correlation | Normal approximation of a t statistic (1.35% at 100 bytes); and uniform bytes aren't normal (Student's t: p < 10⁻⁶ 1.6 times too often on 100 bytes) | Correlation of normal scores; Pitman's permutation distribution |
| Kolmogorov-Smirnov | Compared 256 discrete byte values to a continuous CDF (31%) | 32-bit words; accurate small-λ p-values |
| Anderson-Darling | Same discreteness problem (100%); no p-value | 32-bit words; Marsaglia's asymptotic distribution, and its exact tail beyond A² = 8 |
| Overlapping Template | Binomial variance for a self-overlapping pattern, 2.5× too small (11%); and the count is skewed (z-test with the right variance: p < 10⁻⁶ 2.4 times too often on 1000 bytes) | The count's exact distribution |
| Maurer's Universal | Missing the finite-sample factor c (≈ 0.6): almost never failed. The statistic is skewed (normal: p < 10⁻⁶ 3 times too often on 800 bytes) | σ = c·√(var/K), with c from Coron & Naccache (1998); gamma distribution with the statistic's skewness |
| Binary Matrix Rank | Rounded probabilities; Pearson's χ² (p < 10⁻⁸ 45 times too often with 38 matrices, 1.8 times with 976) | Exact probabilities; G-test, exact for up to 1730 matrices |
| Linear Complexity | Wrong bin probabilities and mean (100%) | NIST §2.10 bins with exact probabilities, M = 500; G-test |
| Cumulative Sums | Second sum of the NIST formula missing (~2.5%) | NIST §2.13 formula |
| Random Excursions | Cycle-count heuristic with an expectation off by 2× (39%) | NIST §2.14 visit counts (≥ 10⁶ bits, ≥ 500 cycles); G-test |
| Birthday Spacing | λ ≈ 10⁹ from a too-small "year": p ≈ 1 for any input | Marsaglia's test: 512 birthdays in 2²⁴ days, 1.98 expected repeats per year |
| Bit Avalanche | z-test of a mean that is a count in disguise | Exact binomial test |
| Monte Carlo Pi | 8-bit grid and a 5% tolerance nothing misses | 32-bit coordinates; exact binomial test |
| Mean & Variance | Variance χ² test assumes normal data; uncorrected minimum | Mean and variance against their moments for uniform bytes, the variance with its skewness; Bonferroni |

### Smaller changes

- The Non-overlapping Template test takes its p-value from its count's exact
  distribution, like the Overlapping one. (Its z-test's tail was 34% too
  small on one side at 5·10⁻⁶ for 1000 bytes.)
- The variance test of Mean & Variance uses the exact variance of a sample
  variance, which is 5% more than its limit on 50 bytes (with the limit,
  p < 10⁻⁶ came up 1.7 times too often).
- The Cumulative Sums p-value is accurate however small it is (it was a
  difference from 1, which is nothing but rounding errors below 10⁻¹⁶).
- A periodogram ordinate of exactly zero, which bytes produce at a quarter
  of the sampling frequency in 1 of 4.4 million inputs of 256 bytes (and in
  half as many of twice the bytes), no longer zeroes the spectral flatness.
- The Permutation Entropy test counts every window of four bytes. Upstream
  leaves out the last one, and with it the last byte of the input.
- Normal tail probabilities use `erfc` directly, so they stay accurate for
  very small p.
- `run_all_tests` doesn't catch a panic in a test, which upstream reported
  as a failed test named "Unknown". None of the tests panics on any data
  (`degenerate_data_is_handled`), so one that did would be a bug, and its
  panic is what says where. A caller that has to survive one runs the
  battery on a thread of its own.
- A p-value that can't be computed fails its test. A p-value isn't capped
  at 1 with `f64::min`, nor a statistic kept from going below 0 with
  `f64::max`: both return their other operand for a NaN, which would then
  come out as a p-value of 1, and pass. A NaN stays one until it is a
  result, which fails it. (No input is known to produce one.)
- `calculate_quality_score` ignores tests that didn't have enough data.
- `TestResult::is_inapplicable` says whether a test had too little data to
  run, so that callers don't have to match the text of `details`.

## Where this departs from NIST SP 800-22

Most of the fixes restore NIST's formulas. In a few places it is NIST's own
formula that miscalibrates the test, and the fork uses something else:

- **Monobit Frequency**: the exact binomial p-value instead of the normal
  one that it tends to.
- **Runs Test**: no frequency pre-test. NIST's formula is only right for
  balanced bits, so NIST fails data whose bits aren't balanced to within 4
  standard deviations, whatever its runs: 6.3·10⁻⁵ of random data, which
  doubles this test's false failures below that level. The number of runs
  has an exact distribution given the number of ones (Wald & Wolfowitz 1940),
  whatever that number is, and the balance is the monobit test's business.
  Data with biased but independent bits now passes this test (and fails
  that one).
- **Longest Run of Ones**, **Binary Matrix Rank**, **Linear Complexity** and
  **Random Excursions**: a G-test (likelihood ratio) instead of Pearson's χ².
  Pearson's statistic grows with the square of a count whose probability
  only falls off exponentially, so its p-values are too small, the more so
  the smaller they are, and with few counts by orders of magnitude. G's
  p-value is exact where the counts are few, and comes from G's own
  distribution where they are sparse. The eight random-excursions p-values
  are Bonferroni-combined into one.
- **Serial Test**: with d the excess of ones over zeros after a 3-bit
  context, NIST's first statistic is the sum of d²/(n/8), n/8 being how
  often a context is expected. The fork divides by how often it occurs,
  which is the variance of d given the data's contexts, and likewise in the
  second statistic. The two only differ when the contexts are unevenly
  frequent, which is when a long run makes NIST's statistic explode. The two
  p-values are Bonferroni-combined into one.
- **Approximate Entropy**: Williams' correction of each context's term.
- **DFT Spectral**: the variance n·0.95·0.05/3.8 of Pareschi, Rovatti & Setti
  (2012) instead of NIST's /4, with which the statistic's standard deviation
  is 1.027 rather than 1. Also a continuity correction, since the statistic is
  a count.
- **Maurer's Universal**: the variance of Coron & Naccache (1998),
  c² = 0.3490 + 0.3941·2^L/K for L = 6. NIST's formula for c is 4% too small
  (1.3% false failures), and 20% too small at the minimum size (3.2%). And a
  gamma distribution rather than a normal one, with the statistic's
  skewness: -(2.054 - 67.4/K - 620/K²)/√K, which is measured (see
  [Calibration](#calibration)), as there is no formula for it.
- **Birthday Spacing**: 1.9814 expected repeats per year instead of
  Marsaglia's m³/4n = 2, which is the large-m limit. The difference adds up
  over many years: with 2, 6% of random 10 MB inputs failed.

The Autocorrelation, correlation, template and spectral flatness tests
aren't NIST's.

## Calibration

Four ignored tests measure it, on all CPUs:

```sh
cargo test --release -p openentropy-tests -- --ignored calibration_table --nocapture
cargo test --release -p openentropy-tests -- --ignored tail_calibration --nocapture
cargo test --release -p openentropy-tests -- --ignored g_test_calibration --nocapture
cargo test --release -p openentropy-tests -- --ignored maurer_skewness --nocapture
```

- `calibration_table` prints each test's false-failure rate (p < 0.01) on OS
  randomness at 22 sizes from 8 B to 125 kB, including the smallest size each
  test accepts, and including the five tests that have no p-value. It runs
  20,000 trials per size and takes a few minutes; set `CALIBRATION_TRIALS`
  to change the number of trials.
- `tail_calibration` prints, for each test that has a p-value and each size,
  how many p-values were below 0.5, 10⁻¹, 10⁻², ... 10⁻⁹, as a ratio to
  how many should be: 1.00 is perfect, and more is too many false failures.
  `TAIL_TESTS`, `TAIL_SIZES`, `TAIL_TRIALS` and `TAIL_SECONDS` choose what
  to measure and for how long. Its random data is a ChaCha12 keystream keyed
  by the OS, which keeps up with billions of trials.
- `g_test_calibration` does the same for the G-test alone on the sparsest
  tables of counts that the battery has (the linear complexity test's with
  200 to 2000 blocks, the random excursions test's with 500 to 3000 cycles),
  by drawing the counts directly, which is thousands of times faster than
  running those tests.
- `maurer_skewness` prints the moments of Maurer's statistic at nine sizes,
  which is where the skewness that its p-value assumes comes from.

The table below is `tail_calibration` on 1.3·10¹⁰ random inputs in all: of
each test's p-values, how many were below each level, as a ratio to how many
should be, over 16 sizes together (13, 20, 50, 100, 160, 256, 400, 555, 720,
1000, 2000, 4000, 8000, 16,000, 32,000 and 125,000 bytes, as far as the test
accepts them), wherever at least 50 should be. "Most" is the largest ratio
at any one size and level at which at least 100 should be, where chance
alone makes for 10% either way.

| Test | Bytes | 0.5 | 0.1 | 10⁻² | 10⁻³ | 10⁻⁴ | 10⁻⁵ | 10⁻⁶ | 10⁻⁷ | Most |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Monobit Frequency | 13–125 k | 0.96 | 0.97 | 0.88 | 0.76 | 0.78 | 0.77 | 0.78 | 0.77 | 1.03 |
| Block Frequency | 160–125 k | 1.00 | 0.99 | 0.97 | 0.95 | 0.91 | 0.85 | 0.79 |  | 1.10 |
| Byte Frequency | 256–125 k | 1.00 | 1.00 | 1.00 | 1.00 | 0.99 | 0.96 | 0.95 |  | 1.11 |
| Runs Test | 13–125 k | 0.94 | 0.91 | 0.85 | 0.79 | 0.79 | 0.76 | 0.79 | 0.67 | 1.12 |
| Longest Run of Ones | 20–125 k | 1.00 | 1.00 | 1.00 | 0.99 | 0.98 | 1.02 | 0.89 |  | 1.09 |
| Serial Test | 13–125 k | 0.69 | 0.74 | 0.72 | 0.65 | 0.59 | 0.52 | 0.48 | 0.33 | 1.02 |
| Approximate Entropy | 50–125 k | 1.00 | 1.00 | 1.00 | 1.00 | 1.01 | 1.02 | 1.05 |  | 1.09 |
| DFT Spectral | 13–125 k | 0.70 | 0.71 | 0.29 | 0.52 | 0.28 | 0.40 | 0.47 |  | 1.09 |
| Spectral Flatness | 256–125 k | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.01 | 0.90 |  | 1.05 |
| Autocorrelation | 555–125 k | 1.00 | 1.00 | 1.00 | 0.99 | 0.99 | 1.00 | 0.87 |  | 1.09 |
| Serial Correlation | 20–125 k | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 0.99 | 0.98 | 1.12 | 1.07 |
| Lag-N Correlation | 400–125 k | 1.00 | 1.00 | 0.99 | 0.97 | 0.96 | 0.89 | 0.95 |  | 1.03 |
| Cross-Correlation | 100–125 k | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 0.99 | 0.98 | 0.99 | 1.04 |
| Kolmogorov-Smirnov | 256–125 k | 0.98 | 0.99 | 1.01 | 1.02 | 1.01 | 1.01 | 0.95 |  | 1.13 |
| Anderson-Darling | 256–125 k | 1.00 | 1.00 | 1.00 | 1.01 | 1.00 | 1.02 | 0.99 |  | 1.12 |
| Overlapping Template | 160–125 k | 0.98 | 0.95 | 0.94 | 0.91 | 0.90 | 0.90 | 0.76 |  | 1.11 |
| Non-overlapping Template | 160–125 k | 0.94 | 0.90 | 0.88 | 0.82 | 0.82 | 0.85 | 0.87 |  | 1.01 |
| Maurer's Universal | 555–125 k | 0.99 | 0.97 | 0.93 | 0.89 | 0.84 | 0.79 | 0.77 |  | 1.03 |
| Binary Matrix Rank | 8 k–125 k | 1.00 | 1.01 | 1.00 | 0.98 |  |  |  |  | 1.04 |
| Linear Complexity | 16 k–125 k | 0.99 | 0.97 | 0.97 | 1.01 |  |  |  |  | 1.03 |
| Cumulative Sums | 13–125 k | 0.97 | 0.96 | 0.89 | 0.84 | 0.79 | 0.76 | 0.71 | 0.77 | 1.07 |
| Random Excursions | 125 k | 0.71 | 0.88 | 0.96 |  |  |  |  |  | 0.96 |
| Birthday Spacing | 2 k–125 k | 0.71 | 0.44 | 0.41 | 0.27 | 0.40 | 0.29 |  |  | 0.95 |
| Bit Avalanche | 100–125 k | 0.98 | 0.97 | 0.94 | 0.93 | 0.90 | 0.89 | 0.87 | 0.85 | 1.04 |
| Monte Carlo Pi | 1 k–125 k | 0.91 | 0.77 | 0.87 | 0.73 | 0.80 | 0.71 | 0.62 |  | 1.05 |
| Mean & Variance | 50–125 k | 0.87 | 0.97 | 0.97 | 0.94 | 0.89 | 0.83 | 0.77 | 0.69 | 1.15 |

- No ratio is above 1.15, at any size or level, and those above 1.1 are
  chance: an exact test can't have more p-values below a level than the
  level allows (the Runs Test's 1.12), and the others came out at 1.02 or
  less when measured again with ten times the inputs.
- Many are below 1, by construction:
  - the exact tests of counts (Monobit, Runs, the two templates, Cumulative
    Sums, Bit Avalanche, Monte Carlo Pi), since a count can't land on every
    level: fewer p-values are below a level than it allows, never more;
  - the tests that combine several p-values by Bonferroni's correction,
    which is only tight far out (Serial, Random Excursions, and Mean &
    Variance at 0.5);
  - DFT Spectral and Birthday Spacing, whose counts are coarse on small
    inputs (they approach 1 as the input grows);
  - Block Frequency, Serial and the correlations on small inputs, whose
    statistics are bounded and have lighter tails than the chi-squared and
    normal distributions they are compared to;
  - Maurer's Universal below 700 bytes, where Coron & Naccache's variance is
    up to 5% too large.
- The tests that take microseconds were also measured on their smallest
  inputs, where their approximations are weakest, with 10⁸ to 8·10⁸ inputs
  per size: of Approximate Entropy, Spectral Flatness, Autocorrelation,
  Serial Correlation, Cross-Correlation, Anderson-Darling and Mean &
  Variance, none is above 1.11 at any level down to 10⁻⁶.
- `g_test_calibration` with 10⁹ draws of the smallest table (10⁸ of the
  largest) puts the G-test between 0.88 and 1.10 at every level down to
  10⁻⁶ on the linear complexity test's tables (200 to 2000 blocks) and the
  random excursions test's (500 to 3000 cycles).
- The Kolmogorov-Smirnov p-values were compared with the exact distribution
  of the statistic (Birnbaum & Tingey 1951): they are within 5% of it at
  every level from 10⁻² to 10⁻⁹ for 250 to 31,250 words. For 50 to 100 words
  they are within 2% down to 10⁻⁴, and larger than it beyond (by up to 1.6
  times, at 10⁻⁹).
- `calibration_table` with 100,000 inputs per size, which pins a rate of 1%
  down to 0.03% either way: no test failed more than 1.09% of them at any
  of the 22 sizes, and the five tests without a p-value failed none.

The tail of a test that takes milliseconds per input can't be measured as
far out as that of one that takes microseconds, and none can be measured
at 10⁻⁸ on 125 kB inputs. What stands in for that is that every p-value is
either exact, or an approximation whose error shrinks as the input grows
and was measured on small inputs, where it is largest and where 10⁹ trials
are possible.

The normal test suite checks the pieces deterministically: the binomial and
runs tails against sums of exact probabilities, the template counts' against
dynamic programming over every count, the exact G-test and its saddlepoint
approximation against every outcome of small tables, the correlation's
moments against every pairing, and the flatness' distribution against
simulated exponentials. It also bounds every test's failure rate
at 16 kB and at 100–1000 bytes (`calibrated_on_random_data`,
`calibrated_on_small_inputs`), covers the tests without a p-value
(`metric_tests_accept_random_data_of_any_size`), and checks that the
repaired tests still catch what they are for (`fixed_tests_detect_defects`),
that constant data fails all of them (`constant_data_fails_every_test`), and
that none of them trips over data that is nothing like random
(`degenerate_data_is_handled`).
