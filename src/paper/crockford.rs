//! Crockford Base32 (<https://www.crockford.com/base32.html>), without a
//! check symbol.
//!
//! Bits are taken most significant first, five per symbol, so a group of 5
//! bytes is exactly 8 symbols. Only whole groups are converted: `paper` writes
//! nothing else.

/// Symbol characters in value order, upper case.
pub const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

const INVALID: u8 = 0xFF;

/// Decoding table, indexed by byte.
const VALUES: [u8; 256] = {
    let mut values = [INVALID; 256];
    let mut i = 0;
    while i < ALPHABET.len() {
        let symbol = ALPHABET[i];
        values[symbol as usize] = i as u8;
        values[symbol.to_ascii_lowercase() as usize] = i as u8;
        i += 1;
    }
    // Letters excluded from the alphabet as digit lookalikes decode as those
    // digits. (`U` is excluded too, but decodes as nothing.)
    values[b'O' as usize] = 0;
    values[b'o' as usize] = 0;
    values[b'I' as usize] = 1;
    values[b'i' as usize] = 1;
    values[b'L' as usize] = 1;
    values[b'l' as usize] = 1;
    values
};

/// The 5-bit symbol that `c` decodes as, if any. Case-insensitive; `O` reads
/// as `0`, and `I` or `L` as `1`.
pub fn value(c: char) -> Option<u8> {
    let value = *VALUES.get(c as usize)?;
    (value != INVALID).then_some(value)
}

pub fn character(symbol: u8) -> char {
    ALPHABET[usize::from(symbol)] as char
}

const GROUP_BYTES: usize = 5;

const GROUP_SYMBOLS: usize = 8;

/// Encodes `bytes` into `symbols`. Panics unless both are whole groups, 8
/// symbols per 5 bytes.
pub fn to_symbols(bytes: &[u8], symbols: &mut [u8]) {
    let (bytes, rest) = bytes.as_chunks::<GROUP_BYTES>();
    let (symbols, room) = symbols.as_chunks_mut::<GROUP_SYMBOLS>();
    assert!(
        rest.is_empty() && room.is_empty() && bytes.len() == symbols.len(),
        "not whole groups"
    );
    for (&[a, b, c, d, e], group) in bytes.iter().zip(symbols) {
        let bits = u64::from_be_bytes([0, 0, 0, a, b, c, d, e]);
        *group = std::array::from_fn(|i| (bits >> (35 - 5 * i)) as u8 & 31);
    }
}

/// Inverse of [`to_symbols`].
pub fn to_bytes(symbols: &[u8], bytes: &mut [u8]) {
    let (symbols, rest) = symbols.as_chunks::<GROUP_SYMBOLS>();
    let (bytes, room) = bytes.as_chunks_mut::<GROUP_BYTES>();
    assert!(
        rest.is_empty() && room.is_empty() && bytes.len() == symbols.len(),
        "not whole groups"
    );
    for (group, bytes) in symbols.iter().zip(bytes) {
        let bits = group.iter().fold(0u64, |bits, &symbol| {
            debug_assert!(symbol < 32);
            bits << 5 | u64::from(symbol)
        });
        let [.., a, b, c, d, e] = bits.to_be_bytes();
        *bytes = [a, b, c, d, e];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode(bytes: &[u8]) -> String {
        let mut symbols = vec![0; bytes.len() / GROUP_BYTES * GROUP_SYMBOLS];
        to_symbols(bytes, &mut symbols);
        symbols.into_iter().map(character).collect()
    }

    fn decode(text: &str) -> Vec<u8> {
        let symbols: Vec<u8> = text.chars().map(|c| value(c).unwrap()).collect();
        let mut bytes = vec![0; symbols.len() / GROUP_SYMBOLS * GROUP_BYTES];
        to_bytes(&symbols, &mut bytes);
        bytes
    }

    #[test]
    fn known_vectors() {
        for (data, text) in [
            (&b""[..], ""),
            // An RFC 4648 test string: the same bit layout, different symbols.
            (b"fooba", "CSQPYRK1"),
            (&[0xFF; 5], "ZZZZZZZZ"),
            (
                &[0x00, 0x44, 0x32, 0x14, 0xC7, 0x42, 0x54, 0xB6, 0x35, 0xCF],
                "0123456789ABCDEF",
            ),
            (
                &[0x84, 0x65, 0x3A, 0x56, 0xD7, 0xC6, 0x75, 0xBE, 0x77, 0xDF],
                "GHJKMNPQRSTVWXYZ",
            ),
        ] {
            assert_eq!(encode(data), text);
            assert_eq!(decode(text), data);
            assert_eq!(decode(&text.to_lowercase()), data);
        }
    }

    #[test]
    fn whole_groups_round_trip() {
        let data: Vec<u8> = (0..=255).rev().collect();
        for groups in 0..=data.len() / GROUP_BYTES {
            let data = &data[..groups * GROUP_BYTES];
            let text = encode(data);
            assert_eq!(text.len(), groups * GROUP_SYMBOLS);
            assert!(text.bytes().all(|b| ALPHABET.contains(&b)));
            assert_eq!(decode(&text), data, "{groups} groups");
        }
    }

    #[test]
    #[should_panic(expected = "not whole groups")]
    fn part_of_a_group_has_no_symbols() {
        to_symbols(&[0; 4], &mut [0; 8]);
    }

    #[test]
    #[should_panic(expected = "not whole groups")]
    fn symbols_need_room_for_their_bytes() {
        to_bytes(&[0; 16], &mut [0; 5]);
    }

    #[test]
    fn symbol_values() {
        for (i, &symbol) in ALPHABET.iter().enumerate() {
            assert_eq!(value(symbol as char), Some(i as u8));
            assert_eq!(value(symbol.to_ascii_lowercase() as char), Some(i as u8));
            assert_eq!(character(i as u8), symbol as char);
        }
        for c in ['O', 'o'] {
            assert_eq!(value(c), Some(0));
        }
        for c in ['I', 'i', 'L', 'l'] {
            assert_eq!(value(c), Some(1));
        }
        // Not symbols: `U`, the check symbols, padding, and anything else.
        for c in [
            'U', 'u', '*', '~', '$', '=', '-', ' ', '\n', 'é', 'Ｏ', '０',
        ] {
            assert_eq!(value(c), None, "{c:?}");
        }
        let symbols = (0..=char::MAX as u32)
            .filter_map(char::from_u32)
            .filter(|&c| value(c).is_some())
            .count();
        assert_eq!(symbols, 10 + 2 * 26 - 2);
    }
}
