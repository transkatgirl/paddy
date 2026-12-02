//! Entropy sources for key generation: a hardware random number generator
//! given as a device (`--entropy-file`), or the CPU's own ([`CpuRng`]).
//!
//! Only true randomness qualifies. The operating system's generator is
//! deliberately not a source: it stretches a seed with a cipher, so a pad
//! made from it would be no stronger than that cipher. Stored files are
//! rejected too (see [`Entropy::device`]).

mod rdseed;

use crate::fsutil::{FileKind, file_kind, read_full};
use crate::units::format_size;
use anyhow::{Context, Result, anyhow, bail};
use rdseed::RdSeed;
use std::fmt;
use std::fs::File;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const CHUNK: usize = 64 * 1024;

const CPU_RNG_NAME: &str = if cfg!(target_arch = "aarch64") {
    "RNDRRS"
} else {
    "RDSEED"
};

/// How long [`CpuRng`] retries a read that returns no value. The entropy
/// source may need time to catch up, and one [`RdSeed::read`] can give up
/// within microseconds.
const PATIENCE: Duration = Duration::from_secs(2);

#[derive(Debug, PartialEq, Eq)]
pub enum CpuRngError {
    /// No generator was detected: the CPU has none, or [`RdSeed`] can't
    /// detect it on this platform.
    Unsupported,
    /// The CPU is of a family or model known to report success for values
    /// that aren't random (see `good_amd` in [`rdseed`]). x86 only.
    #[cfg_attr(
        not(any(target_arch = "x86", target_arch = "x86_64")),
        allow(dead_code)
    )]
    Distrusted,
    /// No value for longer than [`PATIENCE`].
    TimedOut,
    /// The same 64-bit value twice in a row, which a working generator
    /// returns once in 2^64 reads.
    Stuck,
}

impl fmt::Display for CpuRngError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CpuRngError::Unsupported => write!(
                f,
                "this CPU has no hardware random number generator (RDSEED or RNDRRS)"
            ),
            CpuRngError::Distrusted => write!(
                f,
                "this CPU's hardware random number generator ({CPU_RNG_NAME}) is not trusted: \
                 CPUs of its kind are known to have returned values that aren't random"
            ),
            CpuRngError::TimedOut => write!(
                f,
                "this CPU's hardware random number generator ({CPU_RNG_NAME}) is not responding"
            ),
            CpuRngError::Stuck => write!(
                f,
                "this CPU's hardware random number generator ({CPU_RNG_NAME}) returned the same value twice in a row"
            ),
        }
    }
}

impl std::error::Error for CpuRngError {}

/// The CPU's hardware random number generator, read through [`RdSeed`] with
/// retries and a check for stuck output.
///
/// RDSEED (x86) returns the output of the CPU's entropy source (thermal
/// noise), conditioned but not stretched. RNDRRS (AArch64) returns a value
/// from a generator that is reseeded from the CPU's true random source
/// before every read. Neither can be inspected from software, so using them
/// means trusting the CPU's manufacturer.
pub struct CpuRng {
    /// [`RdSeed::read`], or a stub in tests. `None`: no value is ready yet.
    read: Box<dyn FnMut() -> Option<u64>>,
    patience: Duration,
    last: Option<u64>,
}

impl CpuRng {
    /// Returns the CPU's generator if it has one that is trusted and passes
    /// a trial read.
    pub fn detect() -> Result<CpuRng, CpuRngError> {
        let mut rd_seed = RdSeed::detect()?;
        let mut rng = CpuRng::new(move || rd_seed.read(), PATIENCE);
        // Some virtual machines advertise the instruction but never deliver,
        // and some CPUs have delivered a constant.
        rng.fill(&mut [0u8; 64])?;
        Ok(rng)
    }

    fn new(read: impl FnMut() -> Option<u64> + 'static, patience: Duration) -> CpuRng {
        CpuRng {
            read: Box::new(read),
            patience,
            last: None,
        }
    }

    /// Fills `buf`. Errors if a read times out or repeats the value before
    /// it: a failed read is never substituted for.
    pub fn fill(&mut self, buf: &mut [u8]) -> Result<(), CpuRngError> {
        for chunk in buf.chunks_mut(8) {
            let word = self.next()?;
            chunk.copy_from_slice(&word.to_le_bytes()[..chunk.len()]);
        }
        Ok(())
    }

    fn next(&mut self) -> Result<u64, CpuRngError> {
        let word = self.read_patiently()?;
        if self.last == Some(word) {
            return Err(CpuRngError::Stuck);
        }
        self.last = Some(word);
        Ok(word)
    }

    fn read_patiently(&mut self) -> Result<u64, CpuRngError> {
        let mut started = None;
        loop {
            if let Some(word) = (self.read)() {
                return Ok(word);
            }
            if started.get_or_insert_with(Instant::now).elapsed() >= self.patience {
                return Err(CpuRngError::TimedOut);
            }
            std::thread::sleep(Duration::from_micros(100));
        }
    }
}

enum Source {
    Cpu(CpuRng),
    Device { file: File, path: PathBuf },
}

/// Returns what `file` is if it is stored data, which can't be an entropy
/// source. Returns `None` for a character device, a pipe, or a socket. Takes
/// the open file so that what is checked is what is read.
fn stored(file: &File) -> io::Result<Option<&'static str>> {
    Ok(match file_kind(file)? {
        FileKind::Regular => Some("a regular file"),
        FileKind::Directory => Some("a directory"),
        FileKind::Storage if cfg!(windows) => Some("a volume or a drive"),
        FileKind::Storage => Some("a block device"),
        FileKind::CharDevice | FileKind::Other => None,
    })
}

pub struct Entropy {
    source: Source,
    /// Rate limit in bytes per second.
    rate: Option<u64>,
}

impl Entropy {
    pub fn cpu(rng: CpuRng, rate: Option<u64>) -> Entropy {
        Self::new(Source::Cpu(rng), rate)
    }

    /// Opens the device at `path` (`--entropy-file`).
    ///
    /// Errors for stored data (see [`stored`]): two keys made from the same
    /// file would be the same pad, and each would look unused. What is
    /// behind a device isn't examined.
    pub fn device(path: &Path, rate: Option<u64>) -> Result<Entropy> {
        let file = File::open(path)
            .with_context(|| format!("could not open entropy source {}", path.display()))?;
        let stored = stored(&file)
            .with_context(|| format!("could not read entropy source {}", path.display()))?;
        if let Some(what) = stored {
            bail!(
                "--entropy-file takes a hardware random number generator (a character device, \
                 or a pipe from a program that reads one), and {} is {what}. Stored data reads \
                 the same every time, so two keys made from it would be the same pad. To add a \
                 key that is in a file, use `paddy keys <username> import`",
                path.display()
            );
        }
        Ok(Self::reading(file, path, rate))
    }

    /// [`Entropy::device`] for an open file, without the [`stored`] check.
    fn reading(file: File, path: &Path, rate: Option<u64>) -> Entropy {
        let path = path.to_path_buf();
        Self::new(Source::Device { file, path }, rate)
    }

    fn new(source: Source, rate: Option<u64>) -> Entropy {
        Entropy { source, rate }
    }

    pub fn describe(&self) -> String {
        match &self.source {
            Source::Cpu(_) => {
                format!("the CPU's hardware random number generator ({CPU_RNG_NAME})")
            }
            Source::Device { path, .. } => path.display().to_string(),
        }
    }

    /// Bytes per read: at most one second's worth under a rate limit, so
    /// that the reads are spread out rather than bursty.
    fn chunk_size(&self) -> usize {
        match self.rate {
            Some(rate) => usize::try_from(rate).unwrap_or(CHUNK).clamp(1, CHUNK),
            None => CHUNK,
        }
    }

    /// Fills as much of `buf` as possible. Returns fewer than `buf.len()`
    /// bytes only if a device has reached EOF.
    ///
    /// Under a rate limit, returns no sooner than the bytes read are due at
    /// that rate, counted from the start of this call. Time between calls
    /// earns no credit to read faster later: the limit is for a device that
    /// can't be read faster, however long it has been idle. Time spent
    /// blocked in the read does count, so a source that is slower than the
    /// limit isn't slowed further.
    fn fill(&mut self, buf: &mut [u8]) -> Result<usize> {
        let began = Instant::now();
        let n = match &mut self.source {
            Source::Cpu(rng) => {
                rng.fill(buf).map_err(|e| {
                    anyhow!("{e}: give another source of randomness with --entropy-file")
                })?;
                buf.len()
            }
            Source::Device { file, .. } => {
                read_full(file, buf).context("could not read entropy source")?
            }
        };
        if let Some(rate) = self.rate {
            let due = Duration::from_secs_f64(n as f64 / rate as f64);
            let taken = began.elapsed();
            if due > taken {
                std::thread::sleep(due - taken);
            }
        }
        Ok(n)
    }
}

/// Writes `size` bytes of entropy to `out` and returns the number written.
/// With `stop_at_eof`, a device that ends first ends the key early instead
/// of being an error.
pub fn generate(
    entropy: &mut Entropy,
    size: u64,
    stop_at_eof: bool,
    out: &mut impl Write,
) -> Result<u64> {
    let show_progress = io::stderr().is_terminal();
    let mut buf = vec![0u8; entropy.chunk_size()];
    let mut written = 0u64;
    let mut last_progress = Instant::now();

    while written < size {
        let want = buf
            .len()
            .min(usize::try_from(size - written).unwrap_or(usize::MAX));
        let n = entropy.fill(&mut buf[..want])?;
        out.write_all(&buf[..n]).context("could not write key")?;
        written += n as u64;
        if n < want {
            if stop_at_eof {
                break;
            }
            if show_progress {
                eprintln!();
            }
            bail!(
                "the entropy source ran out after {} ({written} bytes) of the requested {}",
                format_size(written),
                format_size(size)
            );
        }
        if show_progress && last_progress.elapsed() >= Duration::from_millis(250) {
            last_progress = Instant::now();
            eprint!(
                "\rgenerating: {} / {} ({:.1}%)   ",
                format_size(written),
                format_size(size),
                written as f64 / size as f64 * 100.0
            );
        }
    }
    if show_progress {
        eprint!("\r\x1b[2K");
    }
    out.flush().context("could not write key")?;
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{TempPath, random_file};
    use std::cell::Cell;
    use std::rc::Rc;

    /// A `CpuRng` whose reads come from `read`, which is passed the 1-based
    /// read number. Also returns the read counter.
    fn cpu_rng(mut read: impl FnMut(u64) -> Option<u64> + 'static) -> (CpuRng, Rc<Cell<u64>>) {
        let reads = Rc::new(Cell::new(0));
        let count = Rc::clone(&reads);
        let rng = CpuRng::new(
            move || {
                count.set(count.get() + 1);
                read(count.get())
            },
            Duration::from_millis(20),
        );
        (rng, reads)
    }

    #[test]
    fn cpu_rng_fills_whole_and_partial_words() {
        let (mut rng, reads) = cpu_rng(|n| Some(n * 0x0101_0101_0101_0101));
        let mut buf = [0u8; 19];
        rng.fill(&mut buf).unwrap();
        assert_eq!(&buf[..8], &[1; 8]);
        assert_eq!(&buf[8..16], &[2; 8]);
        assert_eq!(&buf[16..], &[3; 3]);
        rng.fill(&mut []).unwrap();
        assert_eq!(reads.get(), 3, "an empty buffer reads nothing");
    }

    #[test]
    fn cpu_rng_retries_until_a_value_is_ready() {
        let (mut rng, _) = cpu_rng(|n| n.is_multiple_of(5).then_some(n));
        let mut buf = [0u8; 16];
        rng.fill(&mut buf).unwrap();
        assert_eq!(buf[..8], 5u64.to_le_bytes());
        assert_eq!(buf[8..], 10u64.to_le_bytes());
    }

    #[test]
    fn cpu_rng_gives_up_on_a_generator_that_never_delivers() {
        let (mut rng, _) = cpu_rng(|_| None);
        let mut buf = [0xAAu8; 8];
        assert_eq!(rng.fill(&mut buf), Err(CpuRngError::TimedOut));
        assert_eq!(buf, [0xAA; 8], "nothing was written");
    }

    #[test]
    fn cpu_rng_refuses_a_stuck_generator() {
        for stuck in [0, u64::MAX, 0x1234_5678_9abc_def0] {
            let (mut rng, _) = cpu_rng(move |_| Some(stuck));
            assert_eq!(rng.fill(&mut [0u8; 32]), Err(CpuRngError::Stuck));
        }
    }

    /// Failure is signalled out of band, so zero is a valid value.
    #[test]
    fn a_zero_is_not_taken_for_a_failed_read() {
        let (mut rng, reads) = cpu_rng(|n| Some(if n == 2 { 0 } else { n }));
        let mut buf = [0xAAu8; 24];
        rng.fill(&mut buf).unwrap();
        assert_eq!(buf[8..16], [0; 8]);
        assert_eq!(reads.get(), 3, "nothing was read twice");
    }

    /// Host-dependent: passes with a working generator, or with none in use.
    #[test]
    fn detects_this_cpu() {
        match CpuRng::detect() {
            Ok(mut rng) => {
                let mut a = [0u8; 4096];
                let mut b = [0u8; 4096];
                rng.fill(&mut a).unwrap();
                rng.fill(&mut b).unwrap();
                assert_ne!(a, b);
                assert!(a.iter().any(|&x| x != a[0]));
                eprintln!("hardware random number generator: {CPU_RNG_NAME}");
            }
            Err(why) => {
                // `TimedOut` or `Stuck` would be a detected, trusted generator
                // that doesn't work.
                assert!(
                    matches!(why, CpuRngError::Unsupported | CpuRngError::Distrusted),
                    "{why}"
                );
                eprintln!("no hardware random number generator: {why}");
            }
        }
    }

    fn entropy_file(test: &str, len: usize) -> (TempPath, Vec<u8>) {
        random_file(&format!("entropy-{test}"), len)
    }

    /// Reads the file at `path` as a device is read ([`Entropy::device`]
    /// rejects a file).
    fn reading(path: &Path, rate: Option<u64>) -> Entropy {
        Entropy::reading(File::open(path).unwrap(), path, rate)
    }

    #[test]
    fn a_source_is_read_up_to_the_requested_size() {
        let (path, bytes) = entropy_file("size", 200_001);
        let source = || reading(&path, None);

        let mut out = Vec::new();
        assert_eq!(
            generate(&mut source(), 200_001, false, &mut out).unwrap(),
            200_001
        );
        assert_eq!(out, bytes);
        let mut out = Vec::new();
        assert_eq!(
            generate(&mut source(), 70_000, false, &mut out).unwrap(),
            70_000
        );
        assert_eq!(out, bytes[..70_000]);

        let err = generate(&mut source(), 200_002, false, &mut Vec::new()).unwrap_err();
        assert!(err.to_string().contains("ran out"), "{err}");
        let mut out = Vec::new();
        assert_eq!(
            generate(&mut source(), 200_002, true, &mut out).unwrap(),
            200_001
        );
        assert_eq!(out, bytes);
    }

    /// 10,000 bytes at 20,000 bytes per second take half a second, however
    /// long the source was idle before.
    #[test]
    fn a_rate_limit_gives_no_credit_for_time_not_spent_reading() {
        let (path, _) = entropy_file("idle", 10_000);
        let mut entropy = reading(&path, Some(20_000));
        std::thread::sleep(Duration::from_millis(600));
        let start = Instant::now();
        generate(&mut entropy, 10_000, false, &mut Vec::new()).unwrap();
        assert!(start.elapsed() >= Duration::from_millis(450));

        // Likewise between reads: each of these four takes its own eighth of
        // a second, whatever the pause before it.
        let (path, _) = entropy_file("between", 10_000);
        let mut entropy = reading(&path, Some(20_000));
        let mut buf = [0u8; 2_500];
        let start = Instant::now();
        for _ in 0..4 {
            std::thread::sleep(Duration::from_millis(150));
            assert_eq!(entropy.fill(&mut buf).unwrap(), buf.len());
        }
        assert!(start.elapsed() >= Duration::from_millis(4 * (150 + 125) - 50));
    }

    #[cfg(unix)]
    #[test]
    fn a_device_is_read_as_it_is() {
        let device = |path: &str| Entropy::device(Path::new(path), None).unwrap();
        let mut out = Vec::new();
        assert_eq!(
            generate(&mut device("/dev/zero"), 100_000, false, &mut out).unwrap(),
            100_000
        );
        assert_eq!(out, vec![0; 100_000]);
        let read =
            |stop_at_eof| generate(&mut device("/dev/null"), 10, stop_at_eof, &mut Vec::new());
        assert_eq!(read(true).unwrap(), 0);
        assert!(read(false).is_err());

        let open = |path: &str| File::open(path).unwrap();
        assert_eq!(file_kind(&open("/dev/null")).unwrap(), FileKind::CharDevice);
        assert_eq!(stored(&open("/dev/null")).unwrap(), None);
        assert_eq!(stored(&open("/")).unwrap(), Some("a directory"));
    }
}
