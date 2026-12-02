use super::crypt::{Output, ResolvedKey, read_input};
use crate::armor;
use crate::cli::EncryptArgs;
use crate::label::Armor;
use crate::message::{self, Form, Format, Padding, Span, cell_offset};
use crate::pad::{KeyFile, xor_in_place};
use crate::paper;
use crate::store::KeyKind;
use crate::ui;
use anyhow::{Context, Result, anyhow, bail};

#[derive(Clone, Copy)]
enum Encoding {
    Binary,
    Armor { checksum: bool },
    Paper,
}

impl Encoding {
    /// The [`Form`] to seal the message in. A text block holds whole base64
    /// groups (so no `=` padding) or whole paper lines.
    fn form(self) -> Form {
        let text = |multiple: usize| Form::Text {
            multiple: multiple as u64,
        };
        match self {
            Encoding::Binary => Form::Binary,
            Encoding::Armor { .. } => text(armor::GROUP_BYTES),
            Encoding::Paper => text(paper::LINE_BYTES),
        }
    }

    /// Encodes `written`, which must have been sealed in [`Encoding::form`].
    fn encode(self, written: Vec<u8>) -> Vec<u8> {
        match self {
            Encoding::Binary => written,
            Encoding::Armor { checksum } => {
                armor::encode(Armor::Message, &written, checksum).into_bytes()
            }
            Encoding::Paper => paper::encode(&written).into_bytes(),
        }
    }
}

pub fn run(args: EncryptArgs) -> Result<()> {
    let key = ResolvedKey::resolve(args.key, KeyKind::Send)?;
    // `--offset`, as a cell number.
    let given = args.offset;
    // Checked before reading input, which may be typed interactively.
    if given.is_none() && key.stored.is_none() {
        bail!(
            "a key file has no record of what is used, so --offset is required (0 for a key \
             that has never been used). Pad that is used twice exposes both messages. Import \
             the key to have its usage tracked"
        );
    }
    let format = Format::sequential_if(args.sequential);
    let encoding = match (args.armor, args.paper) {
        (_, true) => Encoding::Paper,
        (true, false) => Encoding::Armor {
            checksum: args.checksum,
        },
        (false, false) => Encoding::Binary,
    };
    let data = read_input(args.input.as_deref())?;
    let form = encoding.form();
    // Size only: the body isn't built until the key is known to have the pad.
    let padding = Padding::from_block(args.padding);
    let body_len = message::built_len(data.len() as u64, format, padding, form)?;
    if let Encoding::Paper = encoding {
        let written_len = form.written_len(format, body_len)?;
        if written_len > paper::MAX_LEN as u64 {
            bail!(
                "message is too long for paper: it takes {written_len} bytes with its format \
                 byte, padding and tag, and the limit is {}",
                paper::MAX_LEN
            );
        }
    }

    // Both locks are held until the offset is saved and the pad destroyed, so
    // that concurrent runs can't use the same pad. A bare key file has only
    // its own lock.
    let mut record = key.lock_record()?;
    let mut key_file = KeyFile::open(&key.path)?;

    let cell = match (&record, given) {
        (Some((keys, name)), Some(cell)) => {
            let offset = cell_offset(cell);
            match keys.get(KeyKind::Send, name) {
                Some(used) if cell < used => ui::warn(format!(
                    "--offset {offset} is before this key's next unused offset ({used}): pad \
                     that is used twice exposes both messages",
                    used = cell_offset(used)
                )),
                Some(used) => ui::warn(format!(
                    "--offset {offset} is used instead of this key's next unused offset \
                     ({used}), which moves to the end of this message",
                    used = cell_offset(used)
                )),
                None => ui::warn(format!(
                    "this key had no offset on record: it is recorded from --offset {offset}"
                )),
            }
            cell
        }
        (Some((keys, name)), None) => match keys.get(KeyKind::Send, name) {
            Some(used) => used,
            // Never treated as unused: keys.toml may have been lost or
            // damaged, and starting over at 0 would reuse pad.
            None => bail!(
                "{user}:{name} has no entry under [send] in {path}, so its next unused offset \
                 is unknown. If the key has never been used, add `{name} = 0` with `paddy keys \
                 {user} edit`. Otherwise give the offset with --offset",
                user = keys.contact().name,
                path = keys.contact().keys_path().display(),
            ),
        },
        (None, given) => given.expect("a key file is only used with --offset"),
    };

    let span = Span::new(cell, body_len)?;
    key_file.room_for(span)?;

    let pad = key_file.read_message_pad(span)?.map_err(|destroyed| {
        anyhow!("{destroyed}: an earlier message used it, so it can't encrypt another")
    })?;
    let mut body = message::build_body(&data, span.body_len())?;
    drop(data);
    xor_in_place(&mut body, &pad.body);
    let written = message::seal(format, form, span, &body, &pad.mac_key);
    drop(pad);
    let out = encoding.encode(written);

    // From the next step on the pad is spent whether or not the message gets
    // out, so surface a bad output path first.
    let output = Output::open(args.output.as_deref(), false, &key_file)?;

    // Record the usage before producing output: if anything after this
    // fails, the pad is wasted rather than at risk of reuse.
    if let Some((keys, name)) = &mut record {
        keys.advance(KeyKind::Send, name, span.end_cell())?;
    }

    // Destroy the pad before releasing the ciphertext, so that this copy of
    // the key can never decrypt it.
    key_file.destroy_message_pad(span).with_context(|| {
        format!(
            "could not erase the pad that this message used in {} (the message was not written)",
            key_file.path().display()
        )
    })?;
    // The pad is gone, so the locks needn't be held during the write.
    drop(key_file);
    drop(record);

    output.write(&out)
}
