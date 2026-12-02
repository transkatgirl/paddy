//! CRC-32, as zlib, PNG and Ethernet compute it: the checksum of an armored
//! block (see `armor`).
//!
//! It guards against accidents only. Any change confined to 32 consecutive
//! bits is caught, which a miscopied character always is, and any other (a
//! lost line, say) with probability 1 - 2^-32. It is no defence against a
//! deliberate change: whoever can change a key block can read the key in it.

/// The polynomial x³² + x²⁶ + x²³ + ... + 1, bit-reversed: the checksum
/// takes each byte's lowest bit first.
const POLYNOMIAL: u32 = 0xEDB8_8320;

/// `TABLE[b]`: byte `b` after eight shift-and-reduce steps by
/// [`POLYNOMIAL`].
const TABLE: [u32; 256] = {
    let mut table = [0; 256];
    let mut byte = 0;
    while byte < table.len() {
        let mut entry = byte as u32;
        let mut bit = 0;
        while bit < 8 {
            entry = if entry & 1 == 1 {
                (entry >> 1) ^ POLYNOMIAL
            } else {
                entry >> 1
            };
            bit += 1;
        }
        table[byte] = entry;
        byte += 1;
    }
    table
};

/// Running checksum of the bytes given to [`Crc32::update`], however they
/// are divided between calls.
#[derive(Clone, Copy, Debug)]
pub struct Crc32(u32);

impl Default for Crc32 {
    /// The register starts as all ones, and [`Crc32::value`] inverts it.
    fn default() -> Crc32 {
        Crc32(!0)
    }
}

impl Crc32 {
    pub fn update(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            let index = (self.0 ^ u32::from(byte)) & 0xFF;
            self.0 = (self.0 >> 8) ^ TABLE[index as usize];
        }
    }

    pub fn value(&self) -> u32 {
        !self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::sample;

    fn checksum(bytes: &[u8]) -> u32 {
        let mut crc = Crc32::default();
        crc.update(bytes);
        crc.value()
    }

    /// Expected values are from zlib's `crc32`.
    #[test]
    fn known_vectors() {
        for (data, expected) in [
            (&b""[..], 0),
            (b"a", 0xE8B7_BE43),
            (b"123456789", 0xCBF4_3926),
            (b"foobar", 0x9EF6_1F95),
            (b"The quick brown fox jumps over the lazy dog", 0x414F_A339),
            (&[0; 32], 0x190A_55AD),
            (&[0xFF; 32], 0xFF6C_AB0B),
        ] {
            assert_eq!(checksum(data), expected, "{data:?}");
        }
    }

    #[test]
    fn the_checksum_is_the_same_however_the_bytes_are_fed() {
        let data = sample(10_007);
        let whole = checksum(&data);
        for step in [1, 3, 48, 4096] {
            let mut crc = Crc32::default();
            for chunk in data.chunks(step) {
                crc.update(chunk);
            }
            assert_eq!(crc.value(), whole, "step {step}");
        }
        let mut crc = Crc32::default();
        crc.update(&data);
        crc.update(&[]);
        assert_eq!(crc.value(), whole);
    }

    /// Models a miscopied character (a change within a few bits) and a lost
    /// line (48 bytes missing).
    #[test]
    fn small_changes_are_always_caught() {
        let data = sample(1000);
        let whole = checksum(&data);
        for at in (0..data.len()).step_by(7) {
            for change in [0x01, 0x80, 0x3F, 0xFF] {
                let mut changed = data.clone();
                changed[at] ^= change;
                assert_ne!(checksum(&changed), whole, "byte {at}");
            }
            // Any change within 32 consecutive bits.
            if at + 4 <= data.len() {
                let mut changed = data.clone();
                changed[at..at + 4].copy_from_slice(&[0xA5, 0x00, 0xFF, 0x5A]);
                if changed != data {
                    assert_ne!(checksum(&changed), whole, "bytes from {at}");
                }
            }
        }
        for lost in [0, 48, 480, 952] {
            let without = [&data[..lost], &data[lost + 48..]].concat();
            assert_ne!(checksum(&without), whole, "48 bytes from {lost}");
        }
        assert_ne!(checksum(&data[..999]), whole);
        assert_ne!(checksum(&[&data[..], &[0]].concat()), whole);
    }
}
