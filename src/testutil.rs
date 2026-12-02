//! Scaffolding shared by the unit tests.

use std::ops::Deref;
use std::path::{Path, PathBuf};

/// A path in the system temp directory; the file or directory tree there is
/// removed on drop.
pub struct TempPath(PathBuf);

impl Deref for TempPath {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for TempPath {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempPath {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A [`TempPath`] for one test; nothing is created. `name` must be unique
/// among tests, which run in parallel; the PID separates concurrent runs.
pub fn temp_path(name: &str) -> TempPath {
    TempPath(std::env::temp_dir().join(format!("paddy-{}-{name}", std::process::id())))
}

/// Writes `len` OS-random bytes to [`temp_path`]`(name)` and returns both.
pub fn random_file(name: &str, len: usize) -> (TempPath, Vec<u8>) {
    let path = temp_path(name);
    let mut bytes = vec![0u8; len];
    getrandom::fill(&mut bytes).unwrap();
    std::fs::write(&path, &bytes).unwrap();
    (path, bytes)
}

/// `n` deterministic bytes with no short period for line or encoding-group
/// boundaries to align with.
pub fn sample(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 7 + i / 3) as u8).collect()
}

/// Deterministic PRNG (splitmix64) for repeatable randomized tests.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }

    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next_u64() as u8).collect()
    }

    /// `k` distinct numbers below `n`, in no particular order.
    pub fn choose(&mut self, n: usize, k: usize) -> Vec<usize> {
        let mut all: Vec<usize> = (0..n).collect();
        for i in 0..k {
            let j = i + self.below(n - i);
            all.swap(i, j);
        }
        all.truncate(k);
        all
    }
}
