use std::{
    env,
    ffi::OsString,
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    num::NonZeroU32,
    path::Path,
    process::ExitCode,
    thread,
};

use fs4::{FileExt, TryLockError};

use paddy::{CELL_SIZE, Pad, decode_offset_message, encode_offset_message};

fn generate(
    path: impl AsRef<Path>,
    sources: impl ExactSizeIterator<Item = OsString>,
    kilocells: u32,
) -> io::Result<()> {
    const BLOCK_SIZE: usize = CELL_SIZE * 64;

    let path = path.as_ref();

    let mut sources = {
        let mut items = Vec::with_capacity(sources.len());

        for source in sources {
            items.push(([0u8; BLOCK_SIZE], File::open(source)?));
        }

        items
    };

    let mut file = OpenOptions::new()
        .read(false)
        .write(true)
        .create_new(true)
        .open(path)?;

    if let Err(error) = FileExt::try_lock(&file) {
        return Err(match error {
            TryLockError::WouldBlock => io::Error::new(
                io::ErrorKind::WouldBlock,
                format!("file is locked by another process: {}", path.display()),
            ),
            TryLockError::Error(e) => io::Error::new(
                e.kind(),
                format!(
                    "failed to acquire exclusive lock on {}: {e}",
                    path.display()
                ),
            ),
        });
    }

    for _ in 0..(kilocells.saturating_mul(16)) {
        thread::scope(|s| {
            let handles = sources
                .iter_mut()
                .map(|source| s.spawn(|| source.1.read_exact(&mut source.0)))
                .collect::<Vec<_>>();

            for handle in handles {
                handle.join().unwrap()?;
            }

            Ok::<_, io::Error>(())
        })?;

        let mut block = [0u8; BLOCK_SIZE];

        for (buffer, _) in sources.iter() {
            for (p, s) in block.iter_mut().zip(buffer.iter().copied()) {
                *p ^= s;
            }
        }

        file.write_all(&block)?;
    }

    file.sync_data()?;

    Ok(())
}

const USAGE: &str = "usage:
    paddy encrypt <pad file> (send offset?)
    paddy decrypt <pad file>
    paddy generate <pad file> <megabytes> <sources ...>";

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);

    let mode = args.next().and_then(|a| a.into_string().ok());

    let Some(path) = args.next() else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };

    let encrypt = match mode.as_deref() {
        Some("generate") => {
            let Some(cells) = args
                .next()
                .and_then(|a| a.into_string().ok())
                .and_then(|a| a.parse::<NonZeroU32>().ok())
            else {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            };

            if args.len() < 1 {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }

            return if let Err(error) = generate(path, args, cells.into()) {
                eprintln!("I/O error: {error}");
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            };
        }
        Some("encrypt") => true,
        Some("decrypt") => false,
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };

    let send_offset = if encrypt {
        match args
            .next()
            .map(|a| a.into_string().ok().and_then(|a| a.parse::<bool>().ok()))
        {
            Some(Some(a)) => a,
            None => false,
            _ => {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
        }
    } else {
        false
    };

    if args.len() > 0 {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }

    let mut pad = match Pad::open(&path) {
        Ok(pad) => pad,
        Err(error) => {
            eprintln!("error opening pad: {error}");
            return ExitCode::FAILURE;
        }
    };

    let mut input = Vec::new();
    if let Err(error) = io::stdin().read_to_end(&mut input) {
        eprintln!("failed to read from stdin: {error}");
        return ExitCode::FAILURE;
    }

    let output = match encrypt {
        true => pad.encrypt(&input).map(|(offset, output)| {
            if send_offset {
                encode_offset_message(output, offset)
            } else {
                output
            }
        }),
        false => {
            let (data, offset) = decode_offset_message(input);

            pad.decrypt(&data, offset).map(|(_, output)| output)
        }
    };

    match output {
        Ok(output) => {
            if let Err(error) = pad.sync() {
                eprintln!("error syncing pad: {error}");
                return ExitCode::FAILURE;
            };

            let mut stdout = io::stdout().lock();

            if let Err(error) = stdout.write_all(&output).and_then(|_| stdout.flush()) {
                eprintln!("failed to write to stdout: {error}");
                return ExitCode::FAILURE;
            }

            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{}", error);
            ExitCode::FAILURE
        }
    }
}
