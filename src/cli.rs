use crate::pad::{CELL_LEN, MAX_KEY_LEN};
use crate::store::{KeyKind, KeyRef, Name};
use crate::units::{parse_nonzero_size, parse_size};
use clap::{Args, Parser, Subcommand};
use std::num::NonZeroU64;
use std::path::PathBuf;

/// Parses an `--offset` (in bytes) into a cell number. This is the only place
/// a byte offset becomes a cell: everything past the command line counts
/// cells, converting back to bytes only for display.
///
/// Errors if the offset isn't a cell boundary or is past the largest key.
pub fn parse_offset(input: &str) -> Result<u32, String> {
    let offset = parse_size(input)?;
    let cell_len = CELL_LEN as u64;
    if !offset.is_multiple_of(cell_len) {
        let next = offset
            .checked_next_multiple_of(cell_len)
            .map(|next| format!(" (the next is {next})"))
            .unwrap_or_default();
        return Err(format!(
            "{offset} is not a multiple of {CELL_LEN} bytes{next}"
        ));
    }
    u32::try_from(offset / cell_len)
        .map_err(|_| format!("{offset} is beyond the largest possible key ({MAX_KEY_LEN} bytes)"))
}

// Help text is written out by hand at 80 columns (70 for an option, which is
// indented by 10), with `verbatim_doc_comment` wherever it has more than a
// summary line: clap is built without `wrap_help`, so it wraps nothing.

/// Information-theoretically secure encryption and authentication
///
/// Paddy encrypts messages with one-time pads and authenticates them with
/// one-time MAC keys. Both are taken from a key: a file of random bytes that
/// you and a contact share in advance. Each message uses up part of the key,
/// and that part is then erased.
#[derive(Parser, Debug)]
#[command(name = "paddy", version, verbatim_doc_comment, after_long_help = AFTER_HELP)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

const AFTER_HELP: &str = "\
Keys:
  A key works in one direction: you encrypt with a sending key, and your
  contact decrypts with their copy of it, a receiving key. Commands take a
  key as USERNAME:KEYNAME, or as the path of a key file that isn't stored
  under a contact.

  A message uses whole 1024-byte cells of the key, so it starts at an offset
  that is a multiple of 1024. Paddy tracks the offset of a stored key. A key
  file has no such record, so you give its offset with --offset.

Files:
  Data is kept in ~/paddy, or in the directory that PADDY_DIR names:

    <username>/card.toml     the contact's details
    <username>/keys.toml     the offsets of the contact's keys
    <username>/send/<key>    sending keys
    <username>/recv/<key>    receiving keys

  Usernames and keynames are lowercase letters and digits. Directories and
  key files are created so that only you can access them.

Sizes and offsets:
  Given and shown in bytes. An SI suffix is accepted: 500kB, 1.5GB.

Locking:
  Commands that run at the same time take turns, so that no pad is used
  twice:

  - A command that uses, exports or deletes a key locks the key file. With a
    stored key, encrypt and decrypt also lock the contact, as do keys edit,
    keys rename, keys delete, contacts rename and contacts delete. A second
    command waits until the first is done. keys edit holds its lock while the
    editor is open.
  - generate and keys import lock the contact only to store the finished key.
    While they run, contacts delete and contacts rename refuse that contact
    instead of waiting.

  A filesystem without file locking gives no such protection: run one command
  at a time there.

Interruptions:
  Ctrl-C stops encrypt and decrypt at once only while nothing would be lost.
  Once a message's pad is being erased or its data written, the command
  finishes first. A command that is killed, or cut off by a crash or a power
  failure, leaves no pad that can be used twice. See the help of encrypt,
  decrypt and generate for what such a run leaves behind.";

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Manage contacts
    ///
    /// A contact is someone you exchange keys with: a username, a card of
    /// optional details about them, and the keys that you share.
    #[command(subcommand, verbatim_doc_comment)]
    Contacts(ContactsCmd),

    /// Manage a contact's keys
    Keys {
        /// The contact whose keys to manage
        username: Name,
        #[command(subcommand)]
        action: KeysCmd,
    },

    /// Generate a key from a hardware random number generator
    ///
    /// Stores the key under USERNAME:KEYNAME, writes it to EXPORT_PATH, or both.
    /// With both, EXPORT_PATH is the copy to hand to your contact:
    ///
    ///   paddy generate bob:k1 /Volumes/usb/k1.pad --size 1GB
    ///
    /// The stored key is a sending key, or a receiving key with --receiving.
    /// Your contact imports the copy as the other kind.
    ///
    /// A key is used up as it encrypts: about 1.03 bytes of key per byte of
    /// message, and at least 1024 bytes per message.
    ///
    /// The randomness comes from the CPU's hardware generator (RDSEED on x86,
    /// RNDRRS on AArch64) unless --entropy-file is given. The operating
    /// system's generator is never used, because it computes its output from
    /// a small seed. Without --entropy-file, generate fails on a CPU that has
    /// no generator, or one that is known to be faulty.
    #[command(verbatim_doc_comment, after_long_help = GENERATE_AFTER_HELP)]
    Generate(GenerateArgs),

    /// Encrypt and authenticate a message
    ///
    /// Encrypts INPUT with the next unused pad of the sending key KEY, and
    /// writes the message. The pad is erased from the key file first, so it
    /// can never encrypt a second message. This copy of the key can't decrypt
    /// the message either: that takes the receiver's copy.
    ///
    /// A message uses whole 1024-byte cells of the key, 992 bytes of each for
    /// encryption: at least one cell, and about 3% more key than message. It
    /// holds at most 4294967295 bytes of data (4.29 GB).
    #[command(verbatim_doc_comment, after_long_help = ENCRYPT_AFTER_HELP)]
    Encrypt(EncryptArgs),

    /// Authenticate and decrypt a message
    ///
    /// Checks the message's tag against the receiving key KEY, and refuses a
    /// message that fails: nothing is output, and no pad or offset changes.
    /// Otherwise writes the data, erases the message's pad from the key file,
    /// and moves the key's stored offset forward to the end of the message. A
    /// message can therefore be decrypted only once: keep the output.
    #[command(verbatim_doc_comment, after_long_help = DECRYPT_AFTER_HELP)]
    Decrypt(DecryptArgs),
}

const GENERATE_AFTER_HELP: &str = "\
Randomness tests:
  generate and keys import test every new key, and discard one that fails:

  - Up to 256 evenly spaced samples of 125 kB go through a battery of
    statistical tests. About 1 in 5,000 truly random keys fails.
  - Every byte is scanned for long runs of one value, and for 16 kB blocks
    whose byte counts are skewed. At most 1 in 500,000,000 truly random keys
    fails.

  Passing shows that the source isn't visibly broken. It doesn't show that
  the key is truly random: the output of a cipher passes too.

Interrupted runs:
  A key is written to a hidden temporary file beside its destination
  (.<name>.paddy-<pid>-<n>), and moved into place once it is complete. A run
  that fails erases the file. A run that is killed leaves it behind, and the
  next generate, keys import or keys export that writes to the same directory
  erases it. A leftover with a second hard link is not overwritten, as it
  could be a link to any file: it is reported, to be removed by hand.";

const ENCRYPT_AFTER_HELP: &str = "\
Formats:
  An unordered message (the default) states its offset in the key, so the
  receiver can decrypt messages in any order. A sequential message
  (--sequential) doesn't. The receiver decrypts it at the offset where the
  message before it ended, so sequential messages are decrypted in the order
  they were sent. Both formats can be used with one key.

  The message is written as binary unless --armor or --paper is given. A
  binary message doesn't say which format it has, so the receiver gives
  --sequential to decrypt a sequential one. A block of text states its format.

Padding:
  Zeros follow the data, so that the message's length reveals less about the
  data's. The length of the whole message is rounded up: to a multiple of 64
  bytes below 2048 bytes, and from there on as Padmé rounds it, which adds
  less than 6.25% (less than 3.13% from 65536 bytes). That length is the
  data's plus 24 bytes (20 with --sequential) for the offset, the data's
  length and the tag. --padding rounds it up to a multiple that you choose.

If encrypt is interrupted:
  Ctrl-C stops encrypt at once until it starts to erase the pad, and nothing
  has changed. From then on encrypt finishes first, and the message is
  written: stopping there would cost the pad and the message.

  A run that is killed, or cut off by a crash or a power failure, may have
  erased pad without writing the whole message or recording the new offset.
  No pad is used twice: a run that would use pad that is erased is refused,
  and names the --offset to continue from. A sequential message is then not
  where the receiver expects it: they need --full-scan, or an unordered
  message from you first.

  With a key file, give the same --offset again. If encrypt reports that the
  pad there is erased, the run got that far: continue from a later offset.";

const DECRYPT_AFTER_HELP: &str = "\
Input:
  Input with a `--- BEGIN PADDY MESSAGE ---` or
  `--- BEGIN PAPER PADDY MESSAGE ---` line in its first 65536 bytes is read
  as that block of text. Text before the line is ignored, and the block
  states the message's format. Any other input is read as a binary message:
  an unordered one, or a sequential one with --sequential or --offset.

Sequential messages:
  A sequential message is tried at the stored offset, which is the end of the
  latest message decrypted so far, of either format. If a message never
  arrives, the sequential messages after it fail authentication. Decrypting
  an unordered message from the sender puts the key back in step, and so does
  --full-scan. --offset decrypts one message at an offset that you know.

Paper messages:
  Type the block in as it is written: each line on a line of its own, with
  the dashes (or spaces) between its groups. Case doesn't matter, O is read
  as 0, and I and L as 1. Type ? for a character that you can't make out: it
  costs half as much to correct as a wrong one. The BEGIN line is required.
  The END line and the blank lines are not.

  A line may have 4 wrong characters or 8 unknown ones (2 x wrong + unknown
  <= 8), a character missing from or added to as many as three groups, or a
  group missing or repeated. Lines may be out of order or repeated, and some
  may be missing: 3 of a 10-line message, more of a longer one. When that
  isn't enough, decrypt lists the lines to check. Nothing changes until a
  message is authenticated, so correct them and try again.

If decrypt is interrupted:
  Ctrl-C stops decrypt at once until it starts to write the data, and nothing
  has changed. From then on decrypt finishes first: it writes the data,
  erases the pad and moves the stored offset. It also finishes once it starts
  to erase what an earlier run left of a message's pad (see below).

  After a run that is killed, or cut off by a crash or a power failure,
  decrypt the message again. If the stored offset has moved past a sequential
  message, give its --offset or use --full-scan. Then either:

  - The message decrypts again. The first run had not begun to erase its pad.
  - The message is refused because its pad has been erased. The first run
    wrote its output and was interrupted while erasing, and this run erases
    what was left. The stored offset may not have moved: the next sequential
    message then needs --offset or --full-scan.";

#[derive(Subcommand, Debug)]
pub enum ContactsCmd {
    /// List contacts
    List,

    /// Show a contact's card and how many keys they have
    Info {
        /// The contact to show
        username: Name,
    },

    /// Edit a contact's card in your editor
    ///
    /// Opens card.toml in $VISUAL, else $EDITOR, else vi (notepad on Windows).
    /// The standard fields are Name, AKA, Pronouns and Description. Any other
    /// entry is a custom field.
    #[command(verbatim_doc_comment)]
    Edit {
        /// The contact whose card to edit
        username: Name,
    },

    /// Add a contact
    ///
    /// Without a username, prompts for one and for the card's fields.
    #[command(verbatim_doc_comment)]
    Add {
        /// Username for the contact: lowercase letters and digits
        username: Option<Name>,
    },

    /// Delete a contact and erase all of their keys
    ///
    /// Every key file is overwritten with zeros before it is deleted, used or
    /// not: unused pad would let whoever recovered it read or forge future
    /// messages. A key or contact directory that is a symbolic link is only
    /// unlinked: what it points to is left untouched.
    ///
    /// Refuses while a key is being generated or imported for the contact.
    #[command(verbatim_doc_comment)]
    Delete {
        /// The contact to delete
        username: Name,
        /// Don't ask for confirmation
        #[arg(short, long)]
        yes: bool,
    },

    /// Rename a contact
    ///
    /// Waits for commands that are using the contact's keys. Refuses while a
    /// key is being generated or imported for the contact.
    #[command(verbatim_doc_comment)]
    Rename {
        /// The contact's current username
        old: Name,
        /// The new username: lowercase letters and digits
        new: Name,
    },
}

#[derive(Subcommand, Debug)]
pub enum KeysCmd {
    /// List keys with their sizes and offsets
    ///
    /// A sending key is listed with how much of it is used, and a receiving
    /// key with the offset where its next sequential message is expected.
    #[command(verbatim_doc_comment)]
    List,

    /// Edit the contact's key offsets (keys.toml) in your editor
    ///
    /// keys.toml has an entry for each key, counted in 1024-byte cells: an
    /// entry of 3 is offset 3072.
    ///
    ///   [send]  the next unused offset of each sending key
    ///   [recv]  where each receiving key expects its next sequential message
    ///
    /// Paddy keeps the entries up to date. Edit them only to repair a record
    /// that was lost or is out of date:
    ///
    /// - encrypt refuses a sending key that has no entry. Enter 0 for a key
    ///   that has never been used. Otherwise enter a cell past everything that
    ///   the key has encrypted, and go higher if you aren't sure: pad that is
    ///   used twice exposes both messages.
    /// - A receiving key that has no entry expects its next sequential message
    ///   at offset 0. Decrypting an unordered message, or any message with
    ///   --full-scan, corrects that without an edit. An entry that is ahead of
    ///   the sender can only be corrected here.
    ///
    /// Anything outside these two tables is rejected, as is an entry that isn't
    /// a whole number from 0 to 4294967295. The editor is then offered again.
    ///
    /// The file is opened in $VISUAL, else $EDITOR, else vi (notepad on
    /// Windows). Other commands that use this contact's keys wait until the
    /// editor exits.
    #[command(verbatim_doc_comment)]
    Edit,

    /// Import a key file, as a receiving key unless --sending
    ///
    /// Copies the key at PATH into the contact's keys: as a receiving key, or
    /// as a sending key with --sending. PATH is a file or a pipe. To make a key
    /// from a device, use `paddy generate --entropy-file`.
    ///
    /// The key's offset starts at 0, so only import a sending key that has
    /// never encrypted anything. Paddy can't tell a used copy from a new key,
    /// and pad that is used twice exposes both messages.
    ///
    /// The key is tested for randomness, and discarded if it fails (see
    /// `paddy generate --help`). It must be 1024 bytes to 4.39 TB long.
    ///
    /// PATH is left untouched: erase it once both parties have the key.
    #[command(verbatim_doc_comment)]
    Import {
        /// Name to store the key under: lowercase letters and digits
        keyname: Name,
        /// The key to import: raw bytes, or a PADDY KEY block with --armor
        path: PathBuf,
        /// Read a PADDY KEY block (base64 text) instead of raw bytes
        ///
        /// If the block has a checksum line, the key has to match it. Text
        /// before the block's BEGIN line is ignored. Without --armor, a file
        /// that contains a block is refused.
        #[arg(long, verbatim_doc_comment)]
        armor: bool,
        #[command(flatten)]
        kind: KindArgs,
        /// Skip the randomness tests
        #[arg(long)]
        skip_tests: bool,
    },

    /// Export a copy of a key: a sending key unless --receiving
    ///
    /// Writes the copy to PATH, which must not exist.
    ///
    /// Export a key before using it. Pad that messages have used is erased,
    /// and is zeros in the copy too: the copy can't decrypt those messages,
    /// and `keys import` discards it unless it is given --skip-tests.
    ///
    /// A raw copy carries nothing that detects damage on the way. A copy made
    /// with --armor has a checksum line, which `keys import --armor` verifies.
    #[command(verbatim_doc_comment)]
    Export {
        /// The key to export
        keyname: Name,
        /// File to write the copy to
        path: PathBuf,
        /// Write a PADDY KEY block: base64 text with a checksum line
        #[arg(long)]
        armor: bool,
        /// Omit the checksum line (requires --armor)
        #[arg(long, requires = "armor")]
        no_checksum: bool,
        #[command(flatten)]
        kind: KindArgs,
    },

    /// Rename a key
    ///
    /// --sending or --receiving is needed only if the contact has both a
    /// sending and a receiving key named OLD.
    #[command(verbatim_doc_comment)]
    Rename {
        /// The key's current name
        old: Name,
        /// The new name: lowercase letters and digits
        new: Name,
        #[command(flatten)]
        kind: KindArgs,
    },

    /// Erase and delete a key
    ///
    /// The key file is overwritten with zeros before it is deleted, used or
    /// not. A key that is a symbolic link is only unlinked: the file that it
    /// points to is left untouched.
    ///
    /// --sending or --receiving is needed only if the contact has both a
    /// sending and a receiving key named KEYNAME.
    #[command(verbatim_doc_comment)]
    Delete {
        /// The key to delete
        keyname: Name,
        #[command(flatten)]
        kind: KindArgs,
        /// Don't ask for confirmation
        #[arg(short, long)]
        yes: bool,
    },
}

/// Which kind of key a command is about. With neither flag, each command has
/// its own default, which its help states.
#[derive(Args, Debug)]
pub struct KindArgs {
    /// The key is a sending key
    #[arg(long, conflicts_with = "receiving")]
    sending: bool,
    /// The key is a receiving key
    #[arg(long)]
    receiving: bool,
}

impl KindArgs {
    pub fn kind(&self) -> Option<KeyKind> {
        if self.sending {
            Some(KeyKind::Send)
        } else if self.receiving {
            Some(KeyKind::Recv)
        } else {
            None
        }
    }

    pub fn flag(kind: KeyKind) -> &'static str {
        match kind {
            KeyKind::Send => "--sending",
            KeyKind::Recv => "--receiving",
        }
    }
}

#[derive(Args, Debug)]
pub struct GenerateArgs {
    /// Store the key under this contact and name
    #[arg(value_name = "USERNAME:KEYNAME")]
    pub target: Option<KeyRef>,

    /// Write the key to this file, which must not exist
    #[arg(value_name = "EXPORT_PATH")]
    pub export: Option<PathBuf>,

    /// Key size in bytes [default: 256MB]
    ///
    /// From 1024 to 4398046510080 (4.39 TB). Without --size, an
    /// --entropy-file that ends before 256 MB makes a smaller key.
    #[arg(long, value_parser = parse_nonzero_size, verbatim_doc_comment)]
    pub size: Option<NonZeroU64>,

    /// Read randomness from this device or pipe
    ///
    /// Used instead of the CPU's generator. It has to be a hardware random
    /// number generator: a character device, or a pipe from a program that
    /// reads one (/dev/stdin). Paddy can't check what is behind it.
    /// /dev/urandom and /dev/random are the operating system's generator,
    /// and a key made from them is not a one-time pad.
    ///
    /// A regular file is refused, as it would make the same key every time.
    /// A key that is already in a file is added with
    /// `paddy keys <username> import`.
    #[arg(long, value_name = "PATH", verbatim_doc_comment)]
    pub entropy_file: Option<PathBuf>,

    /// Read at most this many bytes per second
    #[arg(long, value_name = "BYTES_PER_SEC", value_parser = parse_nonzero_size)]
    pub rate_limit: Option<NonZeroU64>,

    #[command(flatten)]
    pub kind: KindArgs,

    /// Write EXPORT_PATH as base64 text
    ///
    /// A PADDY KEY block, with a CRC-32 checksum line unless --no-checksum
    /// is given.
    #[arg(long, verbatim_doc_comment)]
    pub armor: bool,

    /// Omit the checksum line (requires --armor)
    #[arg(long, requires = "armor")]
    pub no_checksum: bool,

    /// Skip the randomness tests
    #[arg(long)]
    pub skip_tests: bool,
}

#[derive(Args, Debug)]
pub struct EncryptArgs {
    /// Sending key: USERNAME:KEYNAME, or the path of a key file
    #[arg(value_name = "KEY")]
    pub key: KeyRef,

    /// File to encrypt [default: stdin]
    ///
    /// A file is read as it is encrypted, so it can be larger than memory.
    /// Standard input is read into memory first.
    #[arg(verbatim_doc_comment)]
    pub input: Option<PathBuf>,

    /// Write a PADDY MESSAGE block: base64 text
    #[arg(long)]
    pub armor: bool,

    /// Add a checksum line to the block (requires --armor)
    ///
    /// The line is a CRC-32, which decrypt verifies if it is there. The tag
    /// already catches any change to a message: a checksum only
    /// distinguishes damage in transit from a wrong key or offset. It is
    /// not authenticated, so anyone can remove or rewrite the line.
    #[arg(long, requires = "armor", verbatim_doc_comment)]
    pub checksum: bool,

    /// Write a PAPER PADDY MESSAGE block: text to copy by hand
    ///
    /// Crockford Base32 in lines of six 4-character groups, with error
    /// correction for copying mistakes (see `paddy decrypt --help`). A
    /// message with up to 40 bytes of data is 10 lines.
    ///
    /// A paper message holds at most 2280 bytes of data (2284 with
    /// --sequential), or 2355 (2359) with --padding 1.
    // Conflicts with `checksum` explicitly: clap doesn't enforce its
    // `requires = "armor"` when a flag that conflicts with `armor` is given.
    #[arg(long, conflicts_with_all = ["armor", "checksum"], verbatim_doc_comment)]
    pub paper: bool,

    /// Pad the message to a multiple of this many bytes
    ///
    /// Replaces the default padding. 1 is no padding, which reveals the
    /// data's exact length. A larger multiple hides more and uses more pad.
    /// With empty input, this makes a dummy message of a size that you
    /// choose. The receiver needs no matching option.
    ///
    /// The length counts the same 24 bytes (20 with --sequential) as the
    /// default padding. --armor and --paper then add a byte for the format,
    /// and up to 2 or 9 bytes to make a multiple of 3 or 10.
    #[arg(long, value_name = "BYTES", value_parser = parse_nonzero_size, verbatim_doc_comment)]
    pub padding: Option<NonZeroU64>,

    /// Start at this byte offset in the key
    ///
    /// A multiple of 1024. Required for a key file, which has no record of
    /// what is used: 0 for a key that has never been used. For a stored key,
    /// it replaces the recorded offset, which moves forward to the end of
    /// this message. An offset before the recorded one risks using pad
    /// twice, which exposes both messages.
    // Stored as a cell number (see `parse_offset`).
    #[arg(long, value_parser = parse_offset, verbatim_doc_comment)]
    pub offset: Option<u32>,

    /// Use the sequential format, which states no offset
    #[arg(long)]
    pub sequential: bool,

    /// Write the message to this file [default: stdout]
    #[arg(short, long)]
    pub output: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct DecryptArgs {
    /// Receiving key: USERNAME:KEYNAME, or the path of a key file
    #[arg(value_name = "KEY")]
    pub key: KeyRef,

    /// File to decrypt [default: stdin]
    ///
    /// A binary message in a file is read as it is decrypted, so it can be
    /// larger than memory. Standard input and a block of text are read into
    /// memory first.
    #[arg(verbatim_doc_comment)]
    pub input: Option<PathBuf>,

    /// Decrypt a sequential message at this byte offset
    ///
    /// A multiple of 1024, used instead of the stored offset. Implies
    /// --sequential. Required for a sequential message with a key file,
    /// which has no stored offset: 0 for the first message sent with the
    /// key.
    // Stored as a cell number (see `parse_offset`).
    #[arg(long, value_parser = parse_offset, verbatim_doc_comment)]
    pub offset: Option<u32>,

    /// Read binary input as a sequential message
    ///
    /// Not needed for a block of text, which states its own format.
    #[arg(long, verbatim_doc_comment)]
    pub sequential: bool,

    /// If the message fails, try it at every other offset
    ///
    /// Finds a sequential message that is out of step or arrived late, and
    /// an unordered message whose offset was damaged. The offsets nearest
    /// the expected one are tried first, and erased pad is skipped. A
    /// message that is authentic at one of them is decrypted there, and the
    /// stored offset moves forward to its end.
    ///
    /// This has a price. Sequential messages are accepted in any order. A
    /// forgery gets an attempt at every cell of the key instead of one. And
    /// a tag is computed for every cell, which is slow for a long message
    /// in a large key.
    #[arg(long, verbatim_doc_comment)]
    pub full_scan: bool,

    /// Write the data to this file [default: stdout]
    ///
    /// A new file is created readable by you alone. The file is flushed to
    /// disk before the pad is erased. Standard output is not: after a power
    /// failure, both the data and the pad to decrypt it again may be gone.
    #[arg(short, long, verbatim_doc_comment)]
    pub output: Option<PathBuf>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_is_well_formed() {
        Cli::command().debug_assert();
    }

    #[test]
    fn an_offset_flag_names_a_cell() {
        for (offset, cell) in [(0, 0), (1024, 1), (5120, 5), (MAX_KEY_LEN, u32::MAX)] {
            assert_eq!(parse_offset(&offset.to_string()), Ok(cell));
        }
        assert_eq!(parse_offset("1.024kB"), Ok(1));
        assert_eq!(parse_offset("1_024_000"), Ok(1000));

        for (offset, next) in [
            (1, 1024),
            (32, 1024),
            (49, 1024),
            (1023, 1024),
            (1025, 2048),
            (1056, 2048),
            (5000, 5120),
            (MAX_KEY_LEN + 1, MAX_KEY_LEN + 1024),
        ] {
            let expected = format!("{offset} is not a multiple of 1024 bytes (the next is {next})");
            assert_eq!(parse_offset(&offset.to_string()), Err(expected));
        }
        assert!(
            parse_offset("1kB")
                .unwrap_err()
                .contains("(the next is 1024)")
        );
        // No suggestion when the next boundary overflows `u64`.
        let err = parse_offset(&u64::MAX.to_string()).unwrap_err();
        assert!(err.ends_with("is not a multiple of 1024 bytes"), "{err}");

        for offset in [MAX_KEY_LEN + 1024, 1 << 60, u64::MAX - 1023] {
            let err = parse_offset(&offset.to_string()).unwrap_err();
            assert!(
                err.contains("is beyond the largest possible key (4398046510080 bytes)"),
                "{offset}: {err}"
            );
        }
        // Syntax errors are `parse_size`'s, unchanged.
        assert_eq!(parse_offset("1KiB"), parse_size("1KiB").map(|_| 0));
    }

    #[test]
    fn an_offset_that_is_no_cell_is_a_usage_error() {
        let parse = |args: &[&str]| Cli::try_parse_from([&["paddy"], args].concat());
        for command in ["encrypt", "decrypt"] {
            let err = parse(&[command, "bob:k1", "--offset", "5000"]).unwrap_err();
            let said = err.to_string();
            assert!(
                said.contains("--offset") && said.contains("is not a multiple of 1024 bytes"),
                "{said}"
            );
            assert!(parse(&[command, "bob:k1", "--offset", "5120"]).is_ok());
        }
        let Command::Encrypt(args) = parse(&["encrypt", "bob:k1", "--offset", "5.12kB"])
            .unwrap()
            .command
        else {
            panic!("not an encrypt command");
        };
        assert_eq!(args.offset, Some(5));
    }
}
