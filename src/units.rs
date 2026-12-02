//! SI (base 1000) byte-size formatting and parsing.

use std::num::NonZeroU64;

const PREFIXES: [(&str, u64); 6] = [
    ("kB", 1_000),
    ("MB", 1_000_000),
    ("GB", 1_000_000_000),
    ("TB", 1_000_000_000_000),
    ("PB", 1_000_000_000_000_000),
    ("EB", 1_000_000_000_000_000_000),
];

/// Formats a byte count in SI units, e.g. `4.29 GB`. Truncates to three
/// significant digits, so a size is never overstated.
pub fn format_size(bytes: u64) -> String {
    let Some(&(unit, scale)) = PREFIXES.iter().rev().find(|(_, scale)| bytes >= *scale) else {
        return format!("{bytes} B");
    };
    let whole = bytes / scale;
    let decimals = match whole {
        0..=9 => 2,
        10..=99 => 1,
        _ => 0,
    };
    if decimals == 0 {
        return format!("{whole} {unit}");
    }
    let frac = (bytes % scale) as u128 * 10u128.pow(decimals) / scale as u128;
    format!("{whole}.{frac:0width$} {unit}", width = decimals as usize)
}

/// Byte multiplier for a case-insensitive unit: empty, `B`, or a [`PREFIXES`]
/// entry with or without its `B`.
fn unit_scale(unit: &str) -> Option<u64> {
    if unit.is_empty() || unit.eq_ignore_ascii_case("b") {
        return Some(1);
    }
    PREFIXES
        .iter()
        .find(|(name, _)| unit.eq_ignore_ascii_case(name) || unit.eq_ignore_ascii_case(&name[..1]))
        .map(|&(_, scale)| scale)
}

/// Parses a byte count: an integer (`4294967295`) or a number with an SI
/// suffix (`100kB`, `1.5 GB`, `10M`). Rejects binary prefixes (KiB, MiB, ...).
pub fn parse_size(input: &str) -> Result<u64, String> {
    let s = input.trim();
    let split = s
        .find(|c: char| !(c.is_ascii_digit() || c == '.' || c == '_'))
        .unwrap_or(s.len());
    let (number, unit) = s.split_at(split);
    let number: String = number.chars().filter(|&c| c != '_').collect();
    let unit = unit.trim();

    let Some(multiplier) = unit_scale(unit) else {
        return Err(if unit.to_ascii_lowercase().ends_with("ib") {
            format!("binary unit {unit:?} is not supported: use SI units (kB, MB, GB, ...)")
        } else {
            format!("unknown size unit {unit:?} (expected B, kB, MB, GB, TB, ...)")
        });
    };

    if number.is_empty() || number == "." {
        return Err(format!("invalid size {input:?}: expected a number"));
    }

    let (int_part, frac_part) = number.split_once('.').unwrap_or((&number, ""));
    if frac_part.contains('.') {
        return Err(format!("invalid size {input:?}"));
    }
    let int: u128 = if int_part.is_empty() {
        0
    } else {
        int_part
            .parse()
            .map_err(|_| format!("invalid size {input:?}"))?
    };
    let mut total = int
        .checked_mul(multiplier as u128)
        .ok_or_else(|| format!("size {input:?} is too large"))?;

    let frac_digits = frac_part.trim_end_matches('0');
    if !frac_digits.is_empty() {
        if frac_digits.len() > 19 {
            return Err(format!("invalid size {input:?}: too many decimal places"));
        }
        let frac: u128 = frac_digits
            .parse()
            .map_err(|_| format!("invalid size {input:?}"))?;
        let denom = 10u128.pow(frac_digits.len() as u32);
        let scaled = frac * multiplier as u128;
        if !scaled.is_multiple_of(denom) {
            return Err(format!("size {input:?} is not a whole number of bytes"));
        }
        total = total
            .checked_add(scaled / denom)
            .ok_or_else(|| format!("size {input:?} is too large"))?;
    }

    u64::try_from(total).map_err(|_| format!("size {input:?} is too large"))
}

pub fn parse_nonzero_size(input: &str) -> Result<NonZeroU64, String> {
    NonZeroU64::new(parse_size(input)?).ok_or_else(|| "must be greater than zero".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_sizes() {
        assert_eq!(format_size(0), "0 B");
        assert_eq!(format_size(999), "999 B");
        assert_eq!(format_size(1_000), "1.00 kB");
        assert_eq!(format_size(1_024), "1.02 kB");
        assert_eq!(format_size(999_999), "999 kB");
        assert_eq!(format_size(12_345_678), "12.3 MB");
        assert_eq!(format_size(u32::MAX as u64), "4.29 GB");
        assert_eq!(format_size(u64::MAX), "18.4 EB");
    }

    #[test]
    fn parses_sizes() {
        assert_eq!(parse_size("4294967295"), Ok(4_294_967_295));
        assert_eq!(parse_size("1_000"), Ok(1_000));
        assert_eq!(parse_size("100kB"), Ok(100_000));
        assert_eq!(parse_size("100 KB"), Ok(100_000));
        assert_eq!(parse_size("1.5 GB"), Ok(1_500_000_000));
        assert_eq!(parse_size("10M"), Ok(10_000_000));
        assert_eq!(parse_size("2.000MB"), Ok(2_000_000));
        assert_eq!(parse_size(".5k"), Ok(500));
        assert_eq!(parse_size("64B"), Ok(64));
    }

    #[test]
    fn rejects_bad_sizes() {
        assert!(parse_size("").is_err());
        assert!(parse_size("kB").is_err());
        assert!(parse_size("1KiB").is_err());
        assert!(parse_size("1.5").is_err());
        assert!(parse_size("1.0001kB").is_err());
        assert!(parse_size("1.2.3").is_err());
        assert!(parse_size("20EB").is_err());
        // The integer part fits in `u128`; adding the fraction overflows it.
        let whole = u128::MAX / 1000;
        assert_eq!(
            parse_size(&format!("{whole}.999k")),
            Err(format!("size \"{whole}.999k\" is too large"))
        );
        assert!(parse_size(&format!("{}", u128::MAX)).is_err());
        assert!(parse_size("12 parsecs").is_err());
    }

    #[test]
    fn parses_nonzero_sizes() {
        let parse = |input| parse_nonzero_size(input).map(NonZeroU64::get);
        assert_eq!(parse("1"), Ok(1));
        assert_eq!(parse("1kB"), Ok(1000));
        for zero in ["0", "0kB", "0.0 MB"] {
            assert_eq!(
                parse(zero),
                Err("must be greater than zero".to_string()),
                "{zero}"
            );
        }
        assert_eq!(parse("1KiB"), parse_size("1KiB"));
    }
}
