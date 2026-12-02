//! The two Reed-Solomon codes of a paper block (see `paper`), and their
//! fields.
//!
//! - **Inner**, within a line: symbols in GF(32) (x⁵ + x² + 1, α = x), one
//!   per character. A codeword is [`WORD`] polynomial coefficients, highest
//!   power first, with roots α¹ to α⁸; its last [`PARITY`] symbols are the
//!   parity ([`parity`]). [`correct`] fixes any *e* errors and *f* erasures
//!   with 2*e* + *f* ≤ 8.
//! - **Outer**, across lines: symbols in GF(256) (x⁸ + x⁴ + x³ + x² + 1),
//!   one per byte. Each byte column of a block's lines holds the values of
//!   one polynomial at the points 0, 1, 2, ..., so as many lines as it has
//!   coefficients determine the rest ([`interpolate`]). Two spare lines
//!   locate each wrong one ([`wrong_rows`]).
//!
//! All inputs derive from a sealed message, which is public, so nothing here
//! needs to be constant-time.

/// GF(`Q`) for `Q` a power of 2, with x as a primitive element.
struct Field<const Q: usize> {
    /// Powers of x. (The last entry is unused.)
    exp: [u8; Q],
    /// Discrete logarithms to base x. (The entry for 0 is unused.)
    log: [u8; Q],
}

impl<const Q: usize> Field<Q> {
    /// Order of the multiplicative group.
    const ORDER: usize = Q - 1;

    /// The field defined by a primitive polynomial, given as a bit mask.
    const fn new(polynomial: usize) -> Field<Q> {
        let mut exp = [0; Q];
        let mut log = [0; Q];
        let mut element = 1;
        let mut i = 0;
        while i < Self::ORDER {
            exp[i] = element as u8;
            log[element] = i as u8;
            element <<= 1;
            if element >= Q {
                element ^= polynomial;
            }
            i += 1;
        }
        assert!(element == 1, "the polynomial isn't primitive");
        Field { exp, log }
    }

    /// x to the power `n`.
    const fn power(&self, n: usize) -> u8 {
        self.exp[n % Self::ORDER]
    }

    const fn mul(&self, a: u8, b: u8) -> u8 {
        if a == 0 || b == 0 {
            0
        } else {
            self.power(self.log[a as usize] as usize + self.log[b as usize] as usize)
        }
    }

    const fn inverse(&self, a: u8) -> u8 {
        assert!(a != 0, "0 has no inverse");
        self.power(Self::ORDER - self.log[a as usize] as usize)
    }

    /// Evaluates the polynomial `coefficients` (lowest power first) at `x`.
    fn evaluate(&self, coefficients: &[u8], x: u8) -> u8 {
        coefficients
            .iter()
            .rev()
            .fold(0, |sum, &c| self.mul(sum, x) ^ c)
    }
}

static GF32: Field<32> = Field::new(0b10_0101);
static GF256: Field<256> = Field::new(0x11D);

/// Parity symbols per inner codeword.
pub const PARITY: usize = 8;

/// Data symbols per inner codeword.
pub const CARRIED: usize = 20;

/// Total symbols per inner codeword.
pub const WORD: usize = CARRIED + PARITY;

/// The generator polynomial, with roots α¹ to α⁸: its coefficients from the
/// highest power down, without the leading 1.
static GENERATOR: [u8; PARITY] = {
    // Lowest power first, for now.
    let mut product = [0; PARITY + 1];
    product[0] = 1;
    let mut root = 1;
    while root <= PARITY {
        let mut i = PARITY;
        while i > 0 {
            product[i] = product[i - 1] ^ GF32.mul(product[i], GF32.power(root));
            i -= 1;
        }
        product[0] = GF32.mul(product[0], GF32.power(root));
        root += 1;
    }
    let mut generator = [0; PARITY];
    let mut i = 0;
    while i < PARITY {
        generator[i] = product[PARITY - 1 - i];
        i += 1;
    }
    generator
};

pub fn parity(carried: &[u8; CARRIED]) -> [u8; PARITY] {
    let mut remainder = [0; PARITY];
    for symbol in carried {
        let leading = symbol ^ remainder[0];
        remainder.copy_within(1.., 0);
        remainder[PARITY - 1] = 0;
        for (r, &g) in remainder.iter_mut().zip(&GENERATOR) {
            *r ^= GF32.mul(leading, g);
        }
    }
    remainder
}

/// A decoded inner codeword, with the counts of what was corrected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Corrected {
    pub word: [u8; WORD],
    pub errors: usize,
    pub erasures: usize,
}

/// The unique codeword within 2 × errors + erasures ≤ [`PARITY`] of
/// `received`, if there is one.
pub fn correct(received: &[Option<u8>; WORD]) -> Option<Corrected> {
    let erased: Vec<usize> = (0..WORD).filter(|&i| received[i].is_none()).collect();
    if erased.len() > PARITY {
        return None;
    }
    let mut word = received.map(|symbol| symbol.unwrap_or(0));
    let syndromes = syndromes(&word);
    if syndromes != [0; PARITY] {
        let (locator, located) = locate(&syndromes, &erased);
        let wrong: Vec<usize> = (0..WORD)
            .filter(|&i| GF32.evaluate(&locator, GF32.inverse(locator_of(i))) == 0)
            .collect();
        // Invalid unless all the locator's roots are symbol positions and
        // 2e + f ≤ PARITY (`located` is e + f).
        if wrong.len() != located || 2 * located > PARITY + erased.len() {
            return None;
        }
        // Forney's formula, for roots that start at α¹.
        let mut evaluator = [0; PARITY];
        for (i, &l) in locator.iter().enumerate() {
            for (j, &s) in syndromes.iter().enumerate().take(PARITY.saturating_sub(i)) {
                evaluator[i + j] ^= GF32.mul(l, s);
            }
        }
        for &i in &wrong {
            let x = GF32.inverse(locator_of(i));
            // The formal derivative: in characteristic 2, only odd powers
            // contribute.
            let slope = (1..locator.len())
                .step_by(2)
                .fold(0, |sum, k| sum ^ GF32.mul(locator[k], power_of(x, k - 1)));
            if slope == 0 {
                return None;
            }
            word[i] ^= GF32.mul(GF32.evaluate(&evaluator, x), GF32.inverse(slope));
        }
        if self::syndromes(&word) != [0; PARITY] {
            return None;
        }
    }
    let errors = (0..WORD)
        .filter(|&i| received[i].is_some_and(|symbol| symbol != word[i]))
        .count();
    (2 * errors + erased.len() <= PARITY).then_some(Corrected {
        word,
        errors,
        erasures: erased.len(),
    })
}

fn power_of(x: u8, n: usize) -> u8 {
    (0..n).fold(1, |product, _| GF32.mul(product, x))
}

/// The locator of symbol `i`: α to the power that the symbol is the
/// coefficient of.
fn locator_of(i: usize) -> u8 {
    GF32.power(WORD - 1 - i)
}

/// `word` evaluated at α¹ to α⁸.
fn syndromes(word: &[u8; WORD]) -> [u8; PARITY] {
    std::array::from_fn(|i| {
        let root = GF32.power(i + 1);
        word.iter()
            .fold(0, |sum, &symbol| GF32.mul(sum, root) ^ symbol)
    })
}

/// Berlekamp-Massey, initialised with the erasure locator. Returns the errata
/// locator polynomial (lowest power first), whose roots are the inverses of
/// the [`locator_of`] each wrong or missing symbol, and the number of such
/// symbols.
fn locate(syndromes: &[u8; PARITY], erased: &[usize]) -> ([u8; PARITY + 1], usize) {
    let mut locator = [0; PARITY + 1];
    locator[0] = 1;
    for &i in erased {
        let x = locator_of(i);
        for k in (1..=PARITY).rev() {
            locator[k] ^= GF32.mul(x, locator[k - 1]);
        }
    }
    let mut previous = locator;
    let mut located = erased.len();
    for r in erased.len() + 1..=PARITY {
        let discrepancy = (0..r).fold(0, |sum, k| sum ^ GF32.mul(locator[k], syndromes[r - 1 - k]));
        // previous *= x
        previous.copy_within(..PARITY, 1);
        previous[0] = 0;
        let mut next = locator;
        for (n, &p) in next.iter_mut().zip(&previous) {
            *n ^= GF32.mul(discrepancy, p);
        }
        if discrepancy != 0 && 2 * located < r + erased.len() {
            let scale = GF32.inverse(discrepancy);
            previous = locator.map(|c| GF32.mul(c, scale));
            located = r + erased.len() - located;
        }
        locator = next;
    }
    (locator, located)
}

/// Bytes per row of the outer code: one per column.
pub const ROW: usize = 10;

pub type Row = [u8; ROW];

/// The rows at the points `wanted`, by interpolating each column through
/// `known`: (point, row) pairs with distinct points, as many as the column
/// polynomials have coefficients.
pub fn interpolate(known: &[(u8, Row)], wanted: impl IntoIterator<Item = u8>) -> Vec<Row> {
    // Lagrange interpolation: the factors independent of the wanted point.
    let scales: Vec<u8> = known
        .iter()
        .map(|&(point, _)| {
            let product = known
                .iter()
                .filter(|&&(other, _)| other != point)
                .fold(1, |product, &(other, _)| GF256.mul(product, point ^ other));
            GF256.inverse(product)
        })
        .collect();
    wanted
        .into_iter()
        .map(|at| {
            if let Some((_, row)) = known.iter().find(|&&(point, _)| point == at) {
                return *row;
            }
            let product = known
                .iter()
                .fold(1, |product, &(point, _)| GF256.mul(product, at ^ point));
            let mut sum = [0; ROW];
            for (&(point, row), &scale) in known.iter().zip(&scales) {
                let weight = GF256.mul(GF256.mul(product, scale), GF256.inverse(at ^ point));
                for (s, y) in sum.iter_mut().zip(row) {
                    *s ^= GF256.mul(weight, y);
                }
            }
            sum
        })
        .collect()
}

/// The indices in `rows` of the wrong rows, if they number at most half of
/// the spare rows. `rows` is (point, row) pairs with distinct points, and
/// `coefficients` is how many rows determine the rest: the others are spare.
///
/// `None` if no set that small leaves rows that are, per column, the values
/// of one polynomial. If one does, it is unique.
pub fn wrong_rows(rows: &[(u8, Row)], coefficients: usize) -> Option<Vec<usize>> {
    // Gao's decoder, a column at a time. Polynomials are coefficient vectors,
    // lowest power first, without trailing zeros.
    let limit = rows.len().saturating_sub(coefficients) / 2;

    // The product of (x - point) over all points.
    let mut vanishing = vec![1];
    for &(point, _) in rows {
        // vanishing *= x - point (which is x + point in characteristic 2)
        vanishing.insert(0, 0);
        for i in 0..vanishing.len() - 1 {
            vanishing[i] ^= GF256.mul(vanishing[i + 1], point);
        }
    }
    // The Lagrange basis: for each point, the polynomial that vanishes at all
    // the others, and the factor that scales it to 1 at that point.
    let bases: Vec<(Vec<u8>, u8)> = rows
        .iter()
        .map(|&(point, _)| {
            // `vanishing` divided by x - point.
            let mut basis = vec![0; rows.len()];
            let mut carried = 0;
            for i in (0..rows.len()).rev() {
                carried = vanishing[i + 1] ^ GF256.mul(carried, point);
                basis[i] = carried;
            }
            let scale = GF256.inverse(GF256.evaluate(&basis, point));
            (basis, scale)
        })
        .collect();

    // Euclid's algorithm stops at a remainder of degree below (n + k) / 2.
    let enough = (rows.len() + coefficients).div_ceil(2);
    let mut wrong = vec![false; rows.len()];
    for column in 0..ROW {
        // The interpolant through all of this column's values, right or wrong.
        let mut through = vec![0; rows.len()];
        for (&(_, row), (basis, scale)) in rows.iter().zip(&bases) {
            let weight = GF256.mul(row[column], *scale);
            for (t, &b) in through.iter_mut().zip(basis) {
                *t ^= GF256.mul(weight, b);
            }
        }
        // Partial extended Euclid on `vanishing` and `through`. The cofactor of
        // `through` is the error locator, with roots at the wrong points.
        let (mut before, mut remainder) = (vanishing.clone(), trim(through));
        let (mut locator_before, mut locator) = (Vec::new(), vec![1]);
        while remainder.len() > enough {
            let (quotient, rest) = divide(&before, &remainder);
            let next = add_product(&locator_before, &quotient, &locator);
            (before, remainder) = (remainder, rest);
            (locator_before, locator) = (locator, next);
        }
        // The remainder is then the locator times the column's true polynomial,
        // if there is one.
        let (polynomial, rest) = divide(&remainder, &locator);
        if !rest.is_empty() || polynomial.len() > coefficients {
            return None;
        }
        for (wrong, &(point, _)) in wrong.iter_mut().zip(rows) {
            *wrong |= GF256.evaluate(&locator, point) == 0;
        }
    }
    // A row is wrong if it is wrong in any column, so the limit applies to the
    // union over columns.
    let wrong: Vec<usize> = (0..rows.len()).filter(|&i| wrong[i]).collect();
    (wrong.len() <= limit).then_some(wrong)
}

/// Strips trailing zero coefficients.
fn trim(mut polynomial: Vec<u8>) -> Vec<u8> {
    while polynomial.last() == Some(&0) {
        polynomial.pop();
    }
    polynomial
}

/// Quotient and remainder of `a` divided by a nonzero, trimmed `b`.
fn divide(a: &[u8], b: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let scale = GF256.inverse(*b.last().expect("a polynomial that isn't 0"));
    let mut rest = a.to_vec();
    let mut quotient = vec![0; (a.len() + 1).saturating_sub(b.len())];
    for i in (0..quotient.len()).rev() {
        let factor = GF256.mul(rest[i + b.len() - 1], scale);
        quotient[i] = factor;
        for (r, &c) in rest[i..].iter_mut().zip(b) {
            *r ^= GF256.mul(factor, c);
        }
    }
    (trim(quotient), trim(rest))
}

/// `sum` + `a` × `b`.
fn add_product(sum: &[u8], a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut sum = sum.to_vec();
    sum.resize(sum.len().max((a.len() + b.len()).saturating_sub(1)), 0);
    for (i, &x) in a.iter().enumerate() {
        for (s, &y) in sum[i..].iter_mut().zip(b) {
            *s ^= GF256.mul(x, y);
        }
    }
    trim(sum)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::Rng;

    /// Table-free multiplication: shift, add and reduce.
    fn slow_mul(mut a: u16, mut b: u16, polynomial: u16, size: u16) -> u8 {
        let mut product = 0;
        while b != 0 {
            if b & 1 != 0 {
                product ^= a;
            }
            b >>= 1;
            a <<= 1;
            if a >= size {
                a ^= polynomial;
            }
        }
        product as u8
    }

    fn check_field<const Q: usize>(field: &Field<Q>, polynomial: u16) {
        for a in 0..Q as u16 {
            for b in 0..Q as u16 {
                assert_eq!(
                    field.mul(a as u8, b as u8),
                    slow_mul(a, b, polynomial, Q as u16),
                    "{a} * {b}"
                );
            }
            if a != 0 {
                assert_eq!(field.mul(a as u8, field.inverse(a as u8)), 1);
            }
        }
    }

    #[test]
    fn fields_are_the_ones_their_polynomials_make() {
        check_field(&GF32, 0b10_0101);
        check_field(&GF256, 0b1_0001_1101);
    }

    fn word(rng: &mut Rng) -> [u8; WORD] {
        let carried: [u8; CARRIED] = std::array::from_fn(|_| rng.below(32) as u8);
        let mut word = [0; WORD];
        word[..CARRIED].copy_from_slice(&carried);
        word[CARRIED..].copy_from_slice(&parity(&carried));
        word
    }

    fn damage(
        rng: &mut Rng,
        word: &[u8; WORD],
        errors: usize,
        erasures: usize,
    ) -> [Option<u8>; WORD] {
        let mut received = word.map(Some);
        let places = rng.choose(WORD, errors + erasures);
        let (wrong, missing) = places.split_at(errors);
        for &i in wrong {
            received[i] = Some(word[i] ^ (1 + rng.below(31) as u8));
        }
        for &i in missing {
            received[i] = None;
        }
        received
    }

    #[test]
    fn words_have_the_roots_they_should() {
        let mut rng = Rng::new(1);
        for _ in 0..100 {
            assert_eq!(syndromes(&word(&mut rng)), [0; PARITY]);
        }
        assert_eq!(parity(&[0; CARRIED]), [0; PARITY]);
        // The last data symbol is the coefficient of x⁸, and x⁸ modulo the
        // generator is the generator's tail. (`known_vectors` in `paper` is an
        // independent check.)
        let mut carried = [0; CARRIED];
        carried[CARRIED - 1] = 1;
        assert_eq!(parity(&carried), GENERATOR);
    }

    #[test]
    fn damage_within_the_limit_is_put_right() {
        let mut rng = Rng::new(2);
        for erasures in 0..=PARITY {
            for errors in 0..=(PARITY - erasures) / 2 {
                for _ in 0..200 {
                    let word = word(&mut rng);
                    let received = damage(&mut rng, &word, errors, erasures);
                    assert_eq!(
                        correct(&received),
                        Some(Corrected {
                            word,
                            errors,
                            erasures
                        })
                    );
                }
            }
        }
    }

    /// Damage beyond the limit is usually detected. Otherwise the result is
    /// still a codeword within the limit of what was received.
    #[test]
    fn damage_past_the_limit_never_gives_a_worse_answer() {
        let mut rng = Rng::new(3);
        let (mut noticed, mut runs) = (0, 0);
        // Every symbol wrong or missing.
        let all = (WORD - 9, 9);
        for (errors, erasures) in [(5, 0), (6, 0), (4, 1), (1, 7), (0, 9), (12, 2), all] {
            for _ in 0..500 {
                let word = word(&mut rng);
                let received = damage(&mut rng, &word, errors, erasures);
                runs += 1;
                match correct(&received) {
                    None => noticed += 1,
                    Some(corrected) => {
                        assert_eq!(syndromes(&corrected.word), [0; PARITY]);
                        assert!(2 * corrected.errors + corrected.erasures <= PARITY);
                        assert_eq!(corrected.erasures, erasures);
                        assert_ne!(corrected.word, word);
                    }
                }
            }
        }
        assert!(noticed > runs * 7 / 10, "{noticed} of {runs}");
    }

    #[test]
    fn any_of_the_rows_give_the_rest() {
        let mut rng = Rng::new(4);
        for (d, n) in [(1, 4), (2, 5), (16, 19), (40, 45), (238, 255)] {
            let data: Vec<(u8, Row)> = (0..d as u8)
                .map(|i| (i, std::array::from_fn(|_| rng.below(256) as u8)))
                .collect();
            let all = interpolate(&data, 0..n as u8);
            // The code is systematic.
            for (i, row) in &data {
                assert_eq!(all[usize::from(*i)], *row);
            }
            for _ in 0..10 {
                let known: Vec<(u8, Row)> = rng
                    .choose(n, d)
                    .into_iter()
                    .map(|i| (i as u8, all[i]))
                    .collect();
                assert_eq!(interpolate(&known, 0..n as u8), all);
            }
        }
        // One row is a constant polynomial.
        let row = [7; ROW];
        assert_eq!(interpolate(&[(0, row)], [1, 2, 254]), [row; 3]);
        // Two rows are a line: y = 3x + 5, computed by hand.
        let line = [(0, [5; ROW]), (1, [3 ^ 5; ROW])];
        assert_eq!(interpolate(&line, [2, 4]), [[6 ^ 5; ROW], [12 ^ 5; ROW]]);
    }

    /// `count` of the `n` rows of a random `d`-row codeword, at random points,
    /// unordered.
    fn some_rows(rng: &mut Rng, d: usize, n: usize, count: usize) -> Vec<(u8, Row)> {
        let data: Vec<(u8, Row)> = (0..d as u8)
            .map(|i| (i, std::array::from_fn(|_| rng.below(256) as u8)))
            .collect();
        let all = interpolate(&data, 0..n as u8);
        let points = rng.choose(n, count);
        points.into_iter().map(|i| (i as u8, all[i])).collect()
    }

    #[test]
    fn wrong_rows_are_found_with_two_to_spare_for_each() {
        let mut rng = Rng::new(5);
        for (d, n) in [(1, 4), (2, 5), (16, 19), (40, 45), (100, 109), (238, 255)] {
            for round in 0..12 {
                // Some rows are missing.
                let count = n - rng.below(n - d + 1).min(round % 4 * 3);
                let rows = some_rows(&mut rng, d, n, count);
                assert_eq!(wrong_rows(&rows, d), Some(Vec::new()));

                let limit = (count - d) / 2;
                let mut places = rng.choose(count, [limit, limit, 1.min(limit)][round % 3]);
                places.sort_unstable();
                let mut changed = rows.clone();
                for (nth, &i) in places.iter().enumerate() {
                    if (round + nth) % 2 == 0 {
                        changed[i].1 = changed[i].1.map(|y| y ^ (1 + rng.below(255) as u8));
                    } else {
                        changed[i].1[rng.below(ROW)] ^= 1 + rng.below(255) as u8;
                    }
                }
                assert_eq!(wrong_rows(&changed, d), Some(places), "{d} of {count}");
            }
        }
        // No spare rows: errors go undetected. One: detected, not located.
        let rows = some_rows(&mut rng, 16, 19, 17);
        assert_eq!(wrong_rows(&rows[..16], 16), Some(Vec::new()));
        let mut changed = rows.clone();
        changed[3].1[0] ^= 1;
        assert_eq!(wrong_rows(&changed[..16], 16), Some(Vec::new()));
        assert_eq!(wrong_rows(&changed, 16), None);
    }

    /// Too many wrong rows are usually detected. Otherwise the result is still
    /// within the limit, and the remaining rows are consistent.
    #[test]
    fn too_many_wrong_rows_never_give_a_worse_answer() {
        let mut rng = Rng::new(6);
        let (mut noticed, mut runs) = (0, 0);
        for (d, n) in [(1, 4), (2, 6), (3, 9), (16, 19), (40, 45), (238, 255)] {
            let limit = (n - d) / 2;
            for round in 0..40 {
                let rows = some_rows(&mut rng, d, n, n);
                let mut changed = rows.clone();
                for i in rng.choose(n, limit + 1 + round % 3) {
                    // Some are wrong in one column only, which leaves the other
                    // columns within the limit.
                    if round % 2 == 0 {
                        changed[i].1 = changed[i].1.map(|y| y ^ (1 + rng.below(255) as u8));
                    } else {
                        changed[i].1[i % 2] ^= 1 + rng.below(255) as u8;
                    }
                }
                runs += 1;
                let Some(wrong) = wrong_rows(&changed, d) else {
                    noticed += 1;
                    continue;
                };
                assert!(wrong.len() <= limit);
                let right: Vec<(u8, Row)> = (0..n)
                    .filter(|i| !wrong.contains(i))
                    .map(|i| changed[i])
                    .collect();
                let points = right.iter().map(|&(point, _)| point);
                let rest: Vec<Row> = right.iter().map(|&(_, row)| row).collect();
                assert_eq!(interpolate(&right[..d], points), rest);
            }
        }
        assert!(noticed > runs * 7 / 10, "{noticed} of {runs}");
    }

    #[test]
    fn polynomials_divide_and_multiply() {
        let mut rng = Rng::new(7);
        for _ in 0..200 {
            let mut polynomial = |most: usize| {
                // A nonzero leading coefficient, as `divide` requires.
                let len = most - rng.below(6);
                let mut p: Vec<u8> = (0..len).map(|_| rng.below(256) as u8).collect();
                if let Some(last) = p.last_mut() {
                    *last |= 1;
                }
                p
            };
            let (a, b) = (polynomial(12), polynomial(6));
            let (quotient, rest) = divide(&a, &b);
            assert!(rest.len() < b.len());
            assert_eq!(add_product(&rest, &quotient, &b), a);
        }
        // (x + 1)(x + 2) = x² + 3x + 2
        assert_eq!(add_product(&[], &[1, 1], &[2, 1]), [2, 3, 1]);
        assert_eq!(divide(&[2, 3, 1], &[2, 1]), (vec![1, 1], vec![]));
        assert_eq!(trim(vec![0, 0]), []);
    }
}
