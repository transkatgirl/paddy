//! Base64 per RFC 4648 section 4: the standard alphabet, padded with `=`.
//!
//! Decoding also accepts the URL-safe alphabet (`-` for `+`, `_` for `/`, in
//! any mix) and omitted padding, but rejects non-canonical input: partial or
//! excess padding, a dangling character, or nonzero trailing bits.

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Bytes per group. Data of a multiple of this length encodes without
/// padding.
pub const GROUP_BYTES: usize = 3;

/// Characters per group.
const GROUP: u8 = 4;

const PADDING: char = '=';

const INVALID: u8 = 0xFF;

/// Decoding table, indexed by byte.
const VALUES: [u8; 256] = {
    let mut values = [INVALID; 256];
    let mut i = 0;
    while i < ALPHABET.len() {
        values[ALPHABET[i] as usize] = i as u8;
        i += 1;
    }
    // The URL-safe alphabet.
    values[b'-' as usize] = 62;
    values[b'_' as usize] = 63;
    values
};

/// The 6-bit value of `c`, if it is a data character (padding isn't).
fn value(c: char) -> Option<u8> {
    let value = *VALUES.get(c as usize)?;
    (value != INVALID).then_some(value)
}

pub fn encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(GROUP_BYTES) * usize::from(GROUP));
    let (groups, rest) = data.as_chunks::<GROUP_BYTES>();
    for group in groups {
        push_group(&mut out, *group, usize::from(GROUP));
    }
    if !rest.is_empty() {
        let mut group = [0; GROUP_BYTES];
        group[..rest.len()].copy_from_slice(rest);
        push_group(&mut out, group, rest.len() + 1);
    }
    out
}

/// Appends the first `chars` characters of `group`'s encoding, then padding
/// up to a full group.
fn push_group(out: &mut String, group: [u8; GROUP_BYTES], chars: usize) {
    let [a, b, c] = group;
    let bits = u32::from_be_bytes([0, a, b, c]);
    for i in 0..usize::from(GROUP) {
        out.push(if i < chars {
            ALPHABET[(bits >> (18 - 6 * i)) as usize & 63] as char
        } else {
            PADDING
        });
    }
}

/// Why the decoder rejected a character.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unexpected {
    /// Not a base64 character.
    Character,
    /// Padding with no partial group to complete.
    Padding,
    AfterPadding,
}

/// Streaming decoder: emits each byte as soon as it is complete.
#[derive(Default)]
pub struct Decoder {
    /// The low `bits` bits are the ones not yet part of a whole byte.
    acc: u16,
    bits: u8,
    /// Characters so far in the last group, padding included.
    group: u8,
    padded: bool,
}

impl Decoder {
    pub fn push(&mut self, c: char, out: &mut Vec<u8>) -> Result<(), Unexpected> {
        if c == PADDING {
            // A group needs at least two data characters.
            if self.group < 2 {
                return Err(Unexpected::Padding);
            }
            self.padded = true;
        } else {
            let value = value(c).ok_or(Unexpected::Character)?;
            if self.padded {
                return Err(Unexpected::AfterPadding);
            }
            self.acc = (self.acc << 6) | u16::from(value);
            self.bits += 6;
            if self.bits >= 8 {
                self.bits -= 8;
                out.push((self.acc >> self.bits) as u8);
                self.acc &= (1 << self.bits) - 1;
            }
        }
        self.group = (self.group + 1) % GROUP;
        Ok(())
    }

    /// Whether the input so far is a canonical encoding: no dangling
    /// character, zero trailing bits, and padding either absent or complete.
    pub fn is_complete(&self) -> bool {
        let whole = if self.padded {
            self.group == 0
        } else {
            self.group != 1
        };
        whole && self.acc == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, PartialEq, Eq)]
    enum Bad {
        /// Character index.
        At(usize, Unexpected),
        Incomplete,
    }

    fn decode(text: &str) -> Result<Vec<u8>, Bad> {
        let mut decoder = Decoder::default();
        let mut out = Vec::new();
        for (i, c) in text.chars().enumerate() {
            decoder.push(c, &mut out).map_err(|e| Bad::At(i, e))?;
        }
        if decoder.is_complete() {
            Ok(out)
        } else {
            Err(Bad::Incomplete)
        }
    }

    #[test]
    fn known_vectors() {
        // RFC 4648 section 10.
        for (data, text) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(encode(data.as_bytes()), text);
            assert_eq!(decode(text).as_deref(), Ok(data.as_bytes()));
            let bare = text.trim_end_matches('=');
            assert_eq!(decode(bare).as_deref(), Ok(data.as_bytes()));
        }
        assert_eq!(encode(&[0xFF; 3]), "////");
        assert_eq!(encode(&[0xFB; 3]), "+/v7");
    }

    #[test]
    fn every_length_round_trips_in_either_alphabet() {
        let data: Vec<u8> = (0..=255).rev().collect();
        for n in 0..=data.len() {
            let data = &data[..n];
            let text = encode(data);
            assert_eq!(text.len(), n.div_ceil(3) * 4);
            assert_eq!(text.contains('='), !n.is_multiple_of(GROUP_BYTES), "{text}");
            let url = text.replace('+', "-").replace('/', "_");
            let mixed: String = text
                .chars()
                .zip(url.chars())
                .enumerate()
                .map(|(i, (a, b))| if i % 2 == 0 { a } else { b })
                .collect();
            for text in [&text, &url, &mixed] {
                assert_eq!(decode(text).as_deref(), Ok(data), "{text}");
                let bare = text.trim_end_matches('=');
                assert_eq!(decode(bare).as_deref(), Ok(data), "{bare}");
            }
        }
        // The data must have exercised both `+` and `/`.
        let text = encode(&data);
        assert!(text.contains('+') && text.contains('/'));
    }

    #[test]
    fn character_values() {
        for (i, &c) in ALPHABET.iter().enumerate() {
            assert_eq!(value(c as char), Some(i as u8));
        }
        assert_eq!((value('+'), value('-')), (Some(62), Some(62)));
        assert_eq!((value('/'), value('_')), (Some(63), Some(63)));
        for c in ['=', ' ', '\n', '.', ',', '~', 'é', 'Ａ', '０', '–'] {
            assert_eq!(value(c), None, "{c:?}");
        }
        let count = (0..=char::MAX as u32)
            .filter_map(char::from_u32)
            .filter(|&c| value(c).is_some())
            .count();
        assert_eq!(count, 64 + 2);
        // No case folding, no lookalike folding.
        assert_ne!(value('a'), value('A'));
        for (a, b) in [('O', '0'), ('I', '1'), ('l', '1')] {
            assert_ne!(value(a), value(b));
        }
    }

    #[test]
    fn rejects_padding_that_does_not_complete_the_last_group() {
        use Unexpected::{AfterPadding, Padding};
        for (text, bad) in [
            // Partial.
            ("Zg=", Bad::Incomplete),
            ("Zm9vYg=", Bad::Incomplete),
            // Excess.
            ("Zg===", Bad::At(4, Padding)),
            ("Zm8==", Bad::At(4, Padding)),
            ("Zm9v=", Bad::At(4, Padding)),
            ("Zm9v====", Bad::At(4, Padding)),
            // Premature.
            ("=", Bad::At(0, Padding)),
            ("====", Bad::At(0, Padding)),
            ("Z===", Bad::At(1, Padding)),
            ("Zm9vY===", Bad::At(5, Padding)),
            // Followed by data.
            ("Zg==Zg==", Bad::At(4, AfterPadding)),
            ("Zg=v", Bad::At(3, AfterPadding)),
            ("Zm8=Zm9v", Bad::At(4, AfterPadding)),
        ] {
            assert_eq!(decode(text), Err(bad), "{text}");
        }
        assert_eq!(decode("Zm9*"), Err(Bad::At(3, Unexpected::Character)));
    }

    #[test]
    fn rejects_what_encode_never_produces() {
        // A dangling character holds no byte.
        for text in ["Z", "A", "Zm9vY", "Zm9vA"] {
            assert_eq!(decode(text), Err(Bad::Incomplete), "{text}");
        }
        // Nonzero trailing bits.
        for text in ["Zh", "Zh==", "Zn==", "Zm9", "Zm9=", "Zm+", "Zm9vYh=="] {
            assert_eq!(decode(text), Err(Bad::Incomplete), "{text}");
        }
    }
}
