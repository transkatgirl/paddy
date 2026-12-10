/*

Limitations:
- PAD MUST BE TRULY RANDOM
    - Do not use OS randomness or RDRAND as your sole randomness source; It should only be used to whiten a TRNG
- DO NOT KEEP COPIES OF THE PAD FILE OR SHARE IT AMONG MULTIPLE SENDERS; SPENT PAD MUST NEVER BE REUSED
    - Exclude pads from snapshots and backups
- Modifying the underlying Pad file directly can cause UB (see https://docs.rs/memmap2/0.9.12/memmap2/struct.MmapMut.html)
- Serial terminal sources are not properly handled by generate
- Decrypting without require_offset has worst-case cost of O(Pad*Input)
    - Pads > 8MiB use encode_offset + require_offset by default
- Broken or closed stdout will still erase pad

TODO:
- Create `paddy` Rust library
- Binary:
    - Add ctrl+c handling
    - Set filesystem permissions on Windows

*/

use std::{
    collections::HashSet,
    env,
    ffi::OsString,
    fmt::{self, Display, Formatter},
    fs::{self, File, OpenOptions},
    io::{self, ErrorKind, IsTerminal, Read, Write},
    num::NonZeroU32,
    ops::{Deref, DerefMut},
    path::PathBuf,
    process::ExitCode,
    thread,
};

use rand::{RngReader, rngs::SysRng};
use zeroize::Zeroizing;

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
use rdrand::{RdRand, RdSeed};

use paddy::{CELL_SIZE, Pad, decode_offset_message, encode_offset_message};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Source {
    Path(PathBuf),
    Stdin,
    RdSeed,
    RdRand,
    GetRandom,
}

impl Source {
    fn canonicalize(mut self) -> io::Result<Self> {
        if let Self::Path(path) = &mut self {
            *path = path
                .canonicalize()
                .or_else(|_| std::path::absolute(&path))?;
        }

        Ok(self)
    }
    fn is_likely_prng(&self) -> bool {
        match self {
            Self::Path(path) => path.ends_with("dev/random") || path.ends_with("dev/urandom"),
            Self::Stdin => false,
            Self::RdSeed => false,
            Self::RdRand => true,
            Self::GetRandom => true,
        }
    }
    fn into_reader(self) -> io::Result<Box<dyn Read + Send>> {
        Ok(match self {
            Source::Path(path) => Box::new(File::open(&path)?),
            Source::Stdin => Box::new(io::stdin()),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Source::RdSeed => Box::new(RngReader(RdSeed::new().map_err(|_| ErrorKind::NotFound)?)),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Source::RdRand => Box::new(RngReader(RdRand::new().map_err(|_| ErrorKind::NotFound)?)),
            #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
            Source::RdSeed | Source::RdRand => return Err(ErrorKind::NotFound.into()),
            Source::GetRandom => Box::new(RngReader(SysRng)),
        })
    }
}

impl Display for Source {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Path(path) => f.write_str(&path.to_string_lossy()),
            Self::Stdin => f.write_str("stdin"),
            Self::RdSeed => f.write_str("rdseed"),
            Self::RdRand => f.write_str("rdrand"),
            Self::GetRandom => f.write_str("getrandom"),
        }
    }
}

impl From<OsString> for Source {
    fn from(value: OsString) -> Self {
        match value.to_str() {
            Some("-" | "stdin") => Self::Stdin,
            Some("rdseed") => Self::RdSeed,
            Some("rdrand") => Self::RdRand,
            Some("getrandom") => Self::GetRandom,
            _ => Self::Path(PathBuf::from(value)),
        }
    }
}

fn generate(
    mut file: File,
    sources: impl ExactSizeIterator<Item = OsString>,
    megabytes: u32,
) -> io::Result<()> {
    const BLOCK_SIZE: usize = CELL_SIZE * 64;

    let megabytes = megabytes.min(u32::MAX / (1024 * 1024 / CELL_SIZE) as u32);

    file.try_lock().map_err(io::Error::from)?;

    let mut sources = {
        let mut prng_only = true;
        let mut items = Vec::with_capacity(sources.len());
        let mut item_set = HashSet::with_capacity(sources.len());

        for source in sources.map(Source::from) {
            let canonicalized = source.clone().canonicalize()?;

            if item_set.insert(canonicalized.clone()) {
                eprintln!("source: {canonicalized}");

                prng_only &= canonicalized.is_likely_prng();
                items.push((Zeroizing::new([0; BLOCK_SIZE]), source.into_reader()?));
            }
        }

        if prng_only {
            eprintln!("warning: only PRNG sources are present");
        }

        items
    };

    let is_terminal = cfg!(unix) && io::stderr().is_terminal();

    for i in 0..(megabytes.saturating_mul(16)) {
        if i % 16 == 0 {
            eprintln!(
                "{}generating {}/{megabytes} MiB...",
                if i != 0 && is_terminal {
                    "\x1b[A\x1b[K"
                } else {
                    ""
                },
                (i / 16) + 1
            );
        }

        thread::scope(|s| {
            let handles = sources
                .iter_mut()
                .map(|source| s.spawn(|| source.1.read_exact(source.0.deref_mut())))
                .collect::<Vec<_>>();

            handles.into_iter().try_for_each(|h| h.join().unwrap())
        })?;

        for (index, (buffer, _)) in sources.iter().enumerate() {
            if buffer.iter().all(|byte| *byte == buffer[0]) {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "source returned constant data",
                ));
            }

            if sources[..index].iter().any(|(other, ..)| other == buffer) {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "sources returned identical data",
                ));
            }
        }

        let mut block = Zeroizing::new([0; BLOCK_SIZE]);

        for (buffer, _) in &sources {
            for (p, s) in block.iter_mut().zip(buffer.iter()) {
                *p ^= s
            }
        }

        file.write_all(block.deref())?;
    }

    file.sync_data()
}

fn usage() -> ExitCode {
    eprintln!(
        "usage:
    paddy encrypt  <pad: path> (encode_offset:  bool)  (min_length: NonZeroU32)
    paddy decrypt  <pad: path> (require_offset: bool)
    paddy generate <pad: path> <megabytes: NonZeroU32> <stdin | rdseed | rdrand | getrandom | path (e.g. /dev/hwrng)> ..."
    );
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);

    let mode = args.next().and_then(|a| a.into_string().ok());

    let Some(path) = args.next() else {
        return usage();
    };

    let encrypt = match mode.as_deref() {
        Some("generate") => {
            let Some(megabytes) = args
                .next()
                .and_then(|a| a.into_string().ok())
                .and_then(|a| a.parse::<NonZeroU32>().ok())
                .map(u32::from)
            else {
                return usage();
            };

            if args.len() < 1 {
                return usage();
            }

            eprintln!("pad: {}", path.to_string_lossy());

            let mut options = OpenOptions::new();
            options.write(true).create_new(true);

            #[cfg(unix)]
            options.mode(0o600);

            let pad = match options.open(&path) {
                Ok(pad) => pad,
                Err(error) => {
                    eprintln!("error opening pad: {error}");
                    return ExitCode::FAILURE;
                }
            };

            return if let Err(error) = generate(pad, args, megabytes) {
                eprintln!("I/O error: {error}");

                if let Err(error) = fs::remove_file(path) {
                    eprintln!("error removing pad: {error}");
                }

                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            };
        }
        Some("encrypt") => true,
        Some("decrypt") => false,
        _ => return usage(),
    };

    let offset_mode = match args
        .next()
        .map(|a| a.into_string().ok().and_then(|a| a.parse::<bool>().ok()))
    {
        Some(Some(a)) => Some(a),
        None => None,
        _ => return usage(),
    };

    let min_length = if encrypt {
        match args.next().map(|a| {
            a.into_string()
                .ok()
                .and_then(|a| a.parse::<NonZeroU32>().ok())
                .map(u32::from)
        }) {
            Some(Some(a)) => Some(a),
            None => None,
            _ => return usage(),
        }
    } else {
        None
    };

    if args.len() > 0 {
        return usage();
    }

    eprintln!("pad: {}", path.to_string_lossy());

    let mut pad = match Pad::open(path) {
        Ok(pad) => pad,
        Err(error) => {
            eprintln!("error opening pad: {error}");
            return ExitCode::FAILURE;
        }
    };

    let mut input = Zeroizing::new(Vec::new());
    if let Err(error) = io::stdin().read_to_end(&mut input) {
        eprintln!("failed to read from stdin: {error}");
        return ExitCode::FAILURE;
    }

    let offset_mode = offset_mode.unwrap_or_else(|| pad.len() > 1024 * 8);

    let output = if encrypt {
        eprintln!(
            "encrypting {} bytes (encode_offset: {}, min_length: {:?})...",
            input.len(),
            offset_mode,
            min_length,
        );

        pad.encrypt(input, min_length).map(|mut output| {
            if offset_mode {
                encode_offset_message(&mut output.data, output.offset);
            }

            output
        })
    } else {
        eprintln!(
            "decrypting {} bytes (require_offset: {})...",
            input.len(),
            offset_mode
        );

        let (data, offset) = decode_offset_message(&input);

        if offset.is_none() && offset_mode {
            eprintln!("unable to decode message footer");
            return ExitCode::FAILURE;
        }

        match pad.decrypt(data, offset) {
            Ok(output) => Ok(output),
            Err(error)
                if offset.is_some() && !offset_mode && error != "input length is invalid" =>
            {
                pad.decrypt(data, None)
            }
            Err(error) => Err(error),
        }
    };

    match output {
        Ok(output) => {
            if let Err(error) = pad.sync() {
                eprintln!("error syncing pad: {error}");
                return ExitCode::FAILURE;
            }

            if encrypt {
                eprintln!(
                    "offset: {}/{} ({:.2}%)\nconsumed: {} ({:.2}%){}\n",
                    output.offset,
                    pad.len(),
                    (output.offset as f64 / pad.len() as f64) * 100.0,
                    output.cells,
                    (output.cells as f64 / pad.len() as f64) * 100.0,
                    if (output.offset + output.cells) as f64 / pad.len() as f64 > 0.9 {
                        "\nwarning: pad is >90% used"
                    } else {
                        ""
                    }
                );
            } else {
                eprintln!(
                    "offset: {}/{}\nconsumed: {} ({:.2}%)\n",
                    output.offset,
                    pad.len(),
                    output.cells,
                    (output.cells as f64 / pad.len() as f64) * 100.0,
                );
            }

            let mut stdout = io::stdout().lock();

            if let Err(error) = stdout.write_all(&output.data).and_then(|()| stdout.flush()) {
                eprintln!("failed to write to stdout: {error}");
                return ExitCode::FAILURE;
            }

            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
