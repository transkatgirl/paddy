//! Wegman-Carter one-time message authentication.
//!
//! A tag is `(H_r(input) + s) mod 2^128`, where `H_r` is the Poly1305
//! polynomial hash modulo 2^130 - 5 (RFC 8439) and `r`, `s` are 32 bytes of
//! pad never used for anything else (guaranteed by the cell layout; see
//! `message`). With truly random one-time keys this is unconditionally
//! secure: each forgery attempt succeeds with probability at most
//! 8 * ceil(L / 16) / 2^106.
//!
//! `L` is the byte length of the authenticated input (see `message::tag`) for
//! the real or the forged message, whichever is longer. The forger picks the
//! forgery's length, but a message needing more pad than the key has left
//! past its offset is rejected before its tag is checked, so `L` is bounded
//! by the key size.

pub const KEY_LEN: usize = 32;
pub const TAG_LEN: usize = 16;

const MASK44: u64 = (1 << 44) - 1;
const MASK42: u64 = (1 << 42) - 1;

/// Streaming Poly1305 with 44-bit limbs (the poly1305-donna-64 layout).
pub struct Poly1305 {
    r: [u64; 3],
    h: [u64; 3],
    s: [u64; 2],
    buf: [u8; 16],
    buf_len: usize,
}

fn le64(b: &[u8]) -> u64 {
    u64::from_le_bytes(b[..8].try_into().expect("8 bytes"))
}

impl Poly1305 {
    pub fn new(key: &[u8; KEY_LEN]) -> Poly1305 {
        let t0 = le64(&key[0..]);
        let t1 = le64(&key[8..]);
        Poly1305 {
            // Clamp: r &= 0x0ffffffc0ffffffc0ffffffc0fffffff
            r: [
                t0 & 0xffc_0fff_ffff,
                ((t0 >> 44) | (t1 << 20)) & 0xfff_ffc0_ffff,
                (t1 >> 24) & 0x00f_ffff_fc0f,
            ],
            h: [0; 3],
            s: [le64(&key[16..]), le64(&key[24..])],
            buf: [0; 16],
            buf_len: 0,
        }
    }

    /// h = (h + block) * r mod 2^130 - 5. `hibit` is 2^128 for full blocks
    /// (padded partial blocks carry their 0x01 byte explicitly instead).
    fn block(&mut self, m: &[u8], hibit: u64) {
        let [r0, r1, r2] = self.r;
        let [mut h0, mut h1, mut h2] = self.h;
        let s1 = r1 * (5 << 2);
        let s2 = r2 * (5 << 2);

        let t0 = le64(&m[0..]);
        let t1 = le64(&m[8..]);
        h0 += t0 & MASK44;
        h1 += ((t0 >> 44) | (t1 << 20)) & MASK44;
        h2 += ((t1 >> 24) & MASK42) | hibit;

        let mul = |a: u64, b: u64| a as u128 * b as u128;
        let d0 = mul(h0, r0) + mul(h1, s2) + mul(h2, s1);
        let mut d1 = mul(h0, r1) + mul(h1, r0) + mul(h2, s2);
        let mut d2 = mul(h0, r2) + mul(h1, r1) + mul(h2, r0);

        let mut c = (d0 >> 44) as u64;
        h0 = d0 as u64 & MASK44;
        d1 += c as u128;
        c = (d1 >> 44) as u64;
        h1 = d1 as u64 & MASK44;
        d2 += c as u128;
        c = (d2 >> 42) as u64;
        h2 = d2 as u64 & MASK42;
        h0 += c * 5;
        c = h0 >> 44;
        h0 &= MASK44;
        h1 += c;

        self.h = [h0, h1, h2];
    }

    pub fn update(&mut self, mut data: &[u8]) {
        if self.buf_len > 0 {
            let take = (16 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len < 16 {
                return;
            }
            let block = self.buf;
            self.block(&block, 1 << 40);
            self.buf_len = 0;
        }
        let (blocks, rest) = data.as_chunks::<16>();
        for block in blocks {
            self.block(block, 1 << 40);
        }
        self.buf[..rest.len()].copy_from_slice(rest);
        self.buf_len = rest.len();
    }

    pub fn finish(mut self) -> [u8; TAG_LEN] {
        if self.buf_len > 0 {
            let mut block = [0u8; 16];
            block[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
            block[self.buf_len] = 1;
            self.block(&block, 0);
        }
        let [mut h0, mut h1, mut h2] = self.h;

        // Fully carry h.
        let mut c = h1 >> 44;
        h1 &= MASK44;
        h2 += c;
        c = h2 >> 42;
        h2 &= MASK42;
        h0 += c * 5;
        c = h0 >> 44;
        h0 &= MASK44;
        h1 += c;
        c = h1 >> 44;
        h1 &= MASK44;
        h2 += c;
        c = h2 >> 42;
        h2 &= MASK42;
        h0 += c * 5;
        c = h0 >> 44;
        h0 &= MASK44;
        h1 += c;

        // g = h - p; use it if h >= p (constant time).
        let mut g0 = h0 + 5;
        c = g0 >> 44;
        g0 &= MASK44;
        let mut g1 = h1 + c;
        c = g1 >> 44;
        g1 &= MASK44;
        let mut g2 = (h2 + c).wrapping_sub(1 << 42);
        let select_g = (g2 >> 63).wrapping_sub(1); // all ones if g2 didn't underflow
        g0 &= select_g;
        g1 &= select_g;
        g2 &= select_g;
        let keep_h = !select_g;
        h0 = (h0 & keep_h) | g0;
        h1 = (h1 & keep_h) | g1;
        h2 = (h2 & keep_h) | g2;

        // h = (h + s) mod 2^128
        let [t0, t1] = self.s;
        h0 += t0 & MASK44;
        c = h0 >> 44;
        h0 &= MASK44;
        h1 += (((t0 >> 44) | (t1 << 20)) & MASK44) + c;
        c = h1 >> 44;
        h1 &= MASK44;
        h2 += ((t1 >> 24) & MASK42) + c;
        h2 &= MASK42;

        let lo = h0 | (h1 << 44);
        let hi = (h1 >> 20) | (h2 << 24);
        let mut tag = [0u8; TAG_LEN];
        tag[..8].copy_from_slice(&lo.to_le_bytes());
        tag[8..].copy_from_slice(&hi.to_le_bytes());
        tag
    }
}

#[cfg(test)]
pub fn poly1305(key: &[u8; KEY_LEN], msg: &[u8]) -> [u8; TAG_LEN] {
    let mut mac = Poly1305::new(key);
    mac.update(msg);
    mac.finish()
}

/// Constant-time tag comparison.
pub fn tags_equal(a: &[u8; TAG_LEN], b: &[u8; TAG_LEN]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn key(s: &str) -> [u8; 32] {
        hex(s).try_into().unwrap()
    }

    /// RFC 8439 section 2.5.2 and appendix A.3 (#5-#11 exercise carry and
    /// reduction edge cases).
    #[test]
    fn rfc8439_vectors() {
        let z = "00".repeat(16);
        let cases: [(String, Vec<u8>, &str); 8] = [
            (
                "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b".into(),
                b"Cryptographic Forum Research Group".to_vec(),
                "a8061dc1305136c6c22b8baf0c0127a9",
            ),
            (
                format!("02{}{z}", "00".repeat(15)),
                hex(&"ff".repeat(16)),
                "03000000000000000000000000000000",
            ),
            (
                format!("02{}{}", "00".repeat(15), "ff".repeat(16)),
                hex(&format!("02{}", "00".repeat(15))),
                "03000000000000000000000000000000",
            ),
            (
                format!("01{}{z}", "00".repeat(15)),
                hex(&format!(
                    "{}f0{}11{}",
                    "ff".repeat(16),
                    "ff".repeat(15),
                    "00".repeat(15)
                )),
                "05000000000000000000000000000000",
            ),
            (
                format!("01{}{z}", "00".repeat(15)),
                hex(&format!(
                    "{}fb{}{}",
                    "ff".repeat(16),
                    "fe".repeat(15),
                    "01".repeat(16)
                )),
                "00000000000000000000000000000000",
            ),
            (
                format!("02{}{z}", "00".repeat(15)),
                hex(&format!("fd{}", "ff".repeat(15))),
                "faffffffffffffffffffffffffffffff",
            ),
            (
                format!("0100000000000000040000000000000000{}", "00".repeat(15)),
                hex(&format!(
                    "e33594d7505e43b9{}3394d7505e4379cd01{}{z}01{}",
                    "00".repeat(8),
                    "00".repeat(7),
                    "00".repeat(15)
                )),
                "14000000000000005500000000000000",
            ),
            (
                format!("0100000000000000040000000000000000{}", "00".repeat(15)),
                hex(&format!(
                    "e33594d7505e43b9{}3394d7505e4379cd01{}{z}",
                    "00".repeat(8),
                    "00".repeat(7)
                )),
                "13000000000000000000000000000000",
            ),
        ];
        for (i, (k, msg, tag)) in cases.iter().enumerate() {
            assert_eq!(poly1305(&key(k), msg).to_vec(), hex(tag), "vector {i}");
        }
    }

    /// Expected tags come from a big-integer reference implementation.
    #[test]
    fn long_messages_and_streaming() {
        let k: [u8; 32] = std::array::from_fn(|i| ((i * 37 + 11) % 256) as u8);
        for (n, tag) in [
            (33, "62965499975a707f303311331d4b24f3"),
            (1000, "d738daafa18c2ed0224f24f6abe42bdb"),
            (65537, "deb5610ffcd8745ebe0f7ece40e878a4"),
        ] {
            let msg: Vec<u8> = (0..n).map(|i| ((i * 7 + i / 256) % 256) as u8).collect();
            assert_eq!(poly1305(&k, &msg).to_vec(), hex(tag), "length {n}");
            for step in [1, 7, 16, 17, 4096] {
                let mut mac = Poly1305::new(&k);
                for chunk in msg.chunks(step) {
                    mac.update(chunk);
                }
                assert_eq!(mac.finish().to_vec(), hex(tag), "length {n}, step {step}");
            }
        }
    }

    #[test]
    fn tags_are_compared_whole() {
        let t = poly1305(&[7u8; 32], b"ciphertext");
        assert!(tags_equal(&t, &t));
        for i in 0..TAG_LEN {
            let mut other = t;
            other[i] ^= 0x80;
            assert!(!tags_equal(&t, &other), "byte {i}");
        }
    }
}
