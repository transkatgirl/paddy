//! Paddy's binary message format: one-time pad encryption, authenticated with
//! one-time Wegman-Carter tags.
//!
//! Two parties share a [`Pad`], a file of random bytes. [`Pad::encrypt`]
//! turns data into a message, and [`Pad::decrypt`] authenticates a message
//! and recovers its data. Each erases the pad that it used from its own copy.
//!
//! Both stream the message in batches of 1024 cells (see below), so memory
//! use stays at about 3 MiB however large the message is.
//!
//! # Messages
//!
//! ```text
//! unordered:   offset || E( length || data || padding ) || tag
//! sequential:            E( length || data || padding ) || tag
//! ```
//!
//! - `offset`: the number of the cell (see below) where the message starts,
//!   as a little-endian `u32`. A sequential message omits it, and the
//!   receiver keeps count in [`Pad::offset`].
//! - `length`: the size of the data in bytes, as a little-endian `u32`.
//! - `padding`: zeros that round up the length of the whole message (see
//!   [`Padding`]).
//! - `tag`: the Poly1305 tag (RFC 8439), under a MAC key from the pad, of
//!   the format's code (see [`Format`]), the offset, and the ciphertext. A
//!   message is therefore authentic in one format and at one offset only,
//!   even though a sequential message doesn't carry its offset.
//!
//! Neither format identifies itself: the receiver has to know which one to
//! expect.
//!
//! # Cells
//!
//! The pad is divided into cells of [`CELL_LEN`] bytes. The first
//! [`MAC_KEY_LEN`] bytes of every cell are only ever a MAC key, and the rest
//! only ever encrypt:
//!
//! ```text
//! |<------------ cell ------------>|<------------ cell ------------>|
//! | MAC key | encryption           | MAC key | encryption           |
//! ```
//!
//! A message starts at a cell boundary and uses whole cells. Its MAC key is
//! the MAC bytes of its first cell (those of its later cells go unused), and
//! `E(x)` is `x` XORed with the encryption bytes of its cells, in order.
//!
//! The tag's security depends on this separation. Pad that encrypted
//! guessable plaintext, such as padding, is known to anyone who sees the
//! ciphertext, so it must never be accepted as a MAC key. Offsets count
//! cells, so a MAC key can only come from the start of a cell, where there
//! are no encryption bytes.
//!
//! # Erasure
//!
//! Used pad is overwritten with zeros so that it is never used twice. A cell
//! whose MAC bytes are all zero counts as erased and is refused
//! ([`Error::Erased`]): an all-zero MAC key lets anyone compute a tag, and
//! all-zero pad encrypts nothing.
//!
//! [`Pad::encrypt`] erases each batch of cells before writing out what they
//! encrypted, so its pad never holds the key to ciphertext that has left it.
//! In return, a failure after erasure begins loses the message: all of its
//! cells are marked erased before the first is used.
//!
//! [`Pad::decrypt`] erases a message's pad last, after writing out the data,
//! so an earlier failure costs nothing: the message can be decrypted again.
//! After erasure it can't be, which is what rejects a replay.
//!
//! An erasure first zeroes and syncs the MAC bytes of all of the message's
//! cells, those of the first cell last, and only then anything else. However
//! it is interrupted, a cell that has lost any encryption bytes has also
//! lost its MAC bytes, so a partly erased cell is never used.
//!
//! A partly erased cell still holds pad, though, which on the receiving side
//! decrypts a message that was sent. [`Pad::decrypt`] finishes an interrupted
//! erasure when it is given the message again. If the message's MAC key
//! survived, the message is still authentic, which justifies erasing all of
//! its pad ([`Error::AlreadyDecrypted`]). If the MAC key is gone, so are the
//! MAC bytes of every later cell, because it is zeroed after them. What is
//! left of such cells can be erased without authentication
//! ([`Error::Erased`]), since nothing could use it.
//!
//! Erasure overwrites the file in place. What the storage does with the old
//! blocks (wear levelling, snapshots, backups) is out of this crate's reach.
//!
//! # Durability
//!
//! The pad file is synced after each step of an erasure, so that the erasure
//! is on disk before anything else happens. [`Pad::encrypt`] syncs after
//! erasing each batch of cells, before writing out what they encrypted.
//!
//! The output is flushed once everything is written to it. By then
//! [`Pad::encrypt`] has erased the pad and [`Pad::decrypt`] is about to, so
//! the output is the only copy of what it holds. For it to survive a crash,
//! [`Write::flush`] has to make it durable. `File::flush` does nothing, so
//! wrap an output file in a type whose `flush` calls `File::sync_data`.

use ctutils::CtEq;
use poly1305::universal_hash::{KeyInit, UniversalHash};
use poly1305::{Block, Poly1305};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::num::NonZeroU64;

#[cfg(test)]
mod tests;

/// Cell size in bytes. A message uses whole cells and only the MAC key of
/// its first, so larger cells waste less pad on long messages and more on
/// short ones.
pub const CELL_LEN: usize = 1024;

/// Size of the MAC key that starts every cell.
pub const MAC_KEY_LEN: usize = 32;

/// Size of the tag that ends every message.
pub const TAG_LEN: usize = 16;

/// The most data that a message can hold, in bytes: the limit of its
/// `length` field.
pub const MAX_DATA_LEN: u64 = u32::MAX as u64;

/// The most pad that can be used, in bytes: `u32::MAX` cells, so that every
/// cell boundary is an offset that fits in a `u32`. The rest of a larger pad
/// is ignored.
pub const MAX_PAD_LEN: u64 = u32::MAX as u64 * CELL_LEN as u64;

/// Encryption bytes per cell.
const CELL_BODY: usize = CELL_LEN - MAC_KEY_LEN;

/// Cells processed at a time. More mean fewer syncs and more memory.
const BATCH: usize = 1024;

static ZEROS: [u8; BATCH * CELL_LEN] = [0; BATCH * CELL_LEN];

const OFFSET_LEN: usize = 4;

const LENGTH_LEN: usize = 4;

/// A one-time pad and the place in it where the next message goes.
pub struct Pad {
    /// The pad, open for reading and writing. A partial cell at its end is
    /// never used.
    ///
    /// Must not be in append mode, in which a write goes to the end of the
    /// file wherever it was sought to, and reports success. An erasure
    /// checks that its zeros are where they belong and fails if they aren't
    /// ([`Error::Erase`]). It also truncates the file to its original length
    /// if it can, so that the zeros can't complete a partial cell at its
    /// end.
    pub file: File,
    /// The number of the cell where the next message starts.
    ///
    /// [`Pad::encrypt`] puts a message here, and [`Pad::decrypt`] expects a
    /// sequential message here. Both move it past a message when they start
    /// to erase the message's pad, but never backwards. Save it between
    /// messages: it is the only record of which pad is unused.
    pub offset: u32,
}

/// Whether a message carries its offset. The discriminant is the format's
/// code, which the tag covers.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Format {
    /// The message begins with its offset, so messages can be decrypted in
    /// any order.
    Unordered = 1,
    /// The message has no offset and is decrypted at [`Pad::offset`], so
    /// messages must be decrypted in the order they were encrypted.
    Sequential = 2,
}

impl Format {
    /// The format with this code, if any.
    pub fn from_code(code: u8) -> Option<Format> {
        [Format::Unordered, Format::Sequential]
            .into_iter()
            .find(|format| *format as u8 == code)
    }

    fn offset_len(self) -> usize {
        match self {
            Format::Unordered => OFFSET_LEN,
            Format::Sequential => 0,
        }
    }

    /// The offset that `message` states: the first 4 bytes of an unordered
    /// message. `None` if `message` is shorter than that, or the format
    /// carries no offset.
    ///
    /// The stated offset is untrusted, and is not what makes a message
    /// authentic (see [`Pad::decrypt`]).
    pub fn stated_offset(self, message: &[u8]) -> Option<u32> {
        match self {
            Format::Unordered => message.first_chunk().copied().map(u32::from_le_bytes),
            Format::Sequential => None,
        }
    }

    /// Size of everything in a message but its data and padding.
    fn overhead(self) -> u64 {
        (self.offset_len() + LENGTH_LEN + TAG_LEN) as u64
    }

    /// The length of the message that [`Pad::encrypt`] writes in this format
    /// for `data_len` bytes of data. `padding` rounds up the whole message,
    /// not just the data.
    ///
    /// Fails with [`Error::TooLarge`] when [`Pad::encrypt`] would.
    pub fn message_len(self, data_len: u64, padding: Padding) -> Result<u64, Error> {
        if data_len > MAX_DATA_LEN {
            return Err(Error::TooLarge);
        }
        let padded = padding.padded_len(self.overhead() + data_len);
        padded.ok_or(Error::TooLarge)
    }
}

/// How a message's length is rounded up, to reveal less about the length of
/// the data.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Padding {
    /// The default: [Padmé](https://lbarman.ch/blog/padme/), which adds less
    /// than 1/16 to the length and leaves an observer few lengths to tell
    /// apart. A message shorter than 2048 bytes is rounded up to a multiple
    /// of 64 bytes instead, which is at least as coarse.
    #[default]
    Padme,
    /// A multiple of this many bytes. 1 is no padding.
    Block(NonZeroU64),
}

/// A message shorter than this is padded to a multiple of 64 bytes.
const SHORT_LEN: u64 = 2048;

impl Padding {
    /// `len` rounded up, or `None` if that overflows.
    fn padded_len(self, len: u64) -> Option<u64> {
        let multiple = match self {
            // Padmé zeroes the low E - S bits of the length, where
            // E = floor(log2(len)) and S = floor(log2(E)) + 1. Clamping
            // `len` gives every short message the multiple of the longest
            // one, which is 64.
            Padding::Padme => {
                let e = len.max(SHORT_LEN - 1).ilog2();
                1 << (e - (e.ilog2() + 1))
            }
            Padding::Block(block) => block.get(),
        };
        len.checked_next_multiple_of(multiple)
    }
}

/// Why a message wasn't encrypted or decrypted.
///
/// After a failed [`Pad::encrypt`], [`Pad::offset`] tells what was left:
///
/// - If it hasn't moved, nothing was written and nothing erased.
/// - If it has, the message's pad is spent, whatever the error and however
///   much of the pad was erased. The output may hold the start of a message,
///   which has no tag, so nothing can decrypt it. If the flush failed
///   ([`Error::Output`]), it may hold a whole message, which may or may not
///   have reached its destination.
///
/// After a failed [`Pad::decrypt`], the error tells what was left:
///
/// - [`Error::Erase`]: all of the data was written. The message's pad counts
///   as spent, though not all of it was erased.
/// - [`Error::Output`] and [`Error::Changed`]: some of the data may have
///   been written. Nothing was erased, so the message can be decrypted
///   again.
/// - [`Error::Input`] and [`Error::Pad`]: no usable pad was erased. Nothing
///   was written either, unless the message was authentic and the failure
///   came on its second reading (see [`Pad::decrypt`]), which is like
///   [`Error::Output`]. The error doesn't tell which, but whether the output
///   was written to does.
/// - [`Error::AlreadyDecrypted`]: nothing was written. All of the message's
///   pad is erased, and [`Pad::offset`] has moved as for a message that was
///   decrypted.
/// - [`Error::Erased`]: nothing was written. The message's partly erased
///   cells are now fully erased, which removes no usable pad.
/// - Any other error: nothing was written, and no usable pad was erased.
///
/// A late unordered message doesn't move [`Pad::offset`], so for it only the
/// error tells whether the pad was spent.
#[derive(thiserror::Error, Debug)]
pub enum Error {
    /// The pad couldn't be read, or [`Pad::decrypt`] couldn't finish an
    /// interrupted erasure (see [`Error::Erased`] and
    /// [`Error::AlreadyDecrypted`]).
    #[error("could not access the pad")]
    Pad(#[source] io::Error),

    /// The input couldn't be read. An input that ends early on
    /// [`Pad::decrypt`]'s second reading is [`Error::Changed`] instead.
    #[error("could not read the input")]
    Input(#[source] io::Error),

    /// The message's pad couldn't be erased, or its zeros aren't where they
    /// were written (see [`Pad::file`]).
    #[error("could not erase the pad")]
    Erase(#[source] io::Error),

    /// The output couldn't be written or flushed.
    #[error("could not write the output")]
    Output(#[source] io::Error),

    /// The data is longer than [`MAX_DATA_LEN`], or the message's length
    /// doesn't fit in a `u64`.
    #[error("the data is too large for one message")]
    TooLarge,

    /// The message is shorter than an empty one, so it was cut short.
    #[error("the message is too short: {len} bytes, and the shortest is {min}")]
    TooShort { len: u64, min: u64 },

    /// The message doesn't fit in the pad: it starts at `cell` and needs
    /// `cells`, and the pad has `pad_cells` whole cells.
    #[error("a message of {cells} cells at cell {cell} doesn't fit in a pad of {pad_cells} cells")]
    NoRoom {
        cell: u32,
        cells: u64,
        pad_cells: u32,
    },

    /// A cell that the message needs is erased, by an earlier message or an
    /// interrupted erasure. From [`Pad::decrypt`] it is the message's first
    /// cell: without its MAC key, the message can't be authenticated.
    #[error("cell {cell} of the pad is erased")]
    Erased { cell: u32 },

    /// The message is authentic, but a cell after its first is erased. Pad
    /// is only erased once the data is written, so the message was decrypted
    /// before, by a call whose erasure was interrupted.
    #[error("the message was decrypted before: cell {cell} of its pad is erased")]
    AlreadyDecrypted { cell: u32 },

    /// The tag is wrong: the message was changed or cut short, has the other
    /// format, or wasn't encrypted with this pad at this offset.
    #[error("the message is not authentic")]
    NotAuthentic,

    /// The message is authentic but states more data than it holds, so its
    /// sender is faulty.
    #[error("the message states {stated} bytes of data, and holds {held}")]
    BadLength { stated: u32, held: u64 },

    /// The input changed between [`Pad::decrypt`]'s two readings of it, or
    /// ended early on the second. What was written is not authentic.
    ///
    /// A pad that changed during the call gives this too, but only if a cell
    /// of the message was erased or the length that the message states
    /// changed (see [`Pad::decrypt`]).
    #[error("the message changed while it was being decrypted")]
    Changed,
}

impl Pad {
    /// Encrypts the rest of `input` into a message at [`Pad::offset`] and
    /// writes it to `output`, erasing its pad as it goes (see
    /// [Erasure](crate#erasure)).
    ///
    /// A failure before erasure begins leaves everything as it was. That
    /// includes a pad with no room for the message, an erased cell among
    /// those that the message would use, and unreadable input for the first
    /// batch. From then on the pad is spent, whatever happens: see [`Error`]
    /// for what a failure leaves.
    ///
    /// Nothing else may write to the pad's file during the call.
    pub fn encrypt<I: Read + Seek, O: Write>(
        &mut self,
        input: I,
        output: O,
        format: Format,
        padding: Padding,
    ) -> Result<(), Error> {
        self.encrypt_with(input, output, format, padding, || ())
    }

    /// [`Pad::encrypt`], for a caller that has to know when the message can
    /// no longer be given up for nothing: one that puts off a signal from
    /// then on, say.
    ///
    /// `before_erasing` is called once, just before the first of the pad is
    /// erased. Everything that can fail and leave things as they were has
    /// passed by then, and until then nothing has been erased or written and
    /// [`Pad::offset`] hasn't moved. It isn't called if the call fails
    /// first.
    pub fn encrypt_with<I: Read + Seek, O: Write>(
        &mut self,
        mut input: I,
        mut output: O,
        format: Format,
        padding: Padding,
        before_erasing: impl FnOnce(),
    ) -> Result<(), Error> {
        let mut before_erasing = Some(before_erasing);
        let data_len = remaining(&mut input).map_err(Error::Input)?;
        let body_len =
            format.message_len(data_len, padding)? - format.overhead() + LENGTH_LEN as u64;
        let cell = self.offset;
        let end = self.fit(cell, body_len)?;
        let mac_key = self.mac_key(cell)?;
        let mut pad = vec![0u8; batch(cell, end) * CELL_LEN];
        let mut body = vec![0u8; batch(cell, end) * CELL_BODY];
        // Check every cell before erasing any, so that an erased cell can't
        // cut a message short.
        for start in (cell..end).step_by(BATCH) {
            let pad = &mut pad[..batch(start, end) * CELL_LEN];
            self.read(start, pad).map_err(Error::Pad)?;
            if let Some(cell) = first_erased(start, pad) {
                return Err(Error::Erased { cell });
            }
        }

        let mut tagger = Tagger::new(&mac_key, format, cell);
        // `Format::message_len` checked that `data_len` fits.
        let length = (data_len as u32).to_le_bytes();
        let mut plain = length.chain(input).take(LENGTH_LEN as u64 + data_len);
        let mut body_left = body_len;
        for start in (cell..end).step_by(BATCH) {
            let first = start == cell;
            let pad = &mut pad[..batch(start, end) * CELL_LEN];
            // This batch's part of the body: what is left of the length and
            // the data, then zeros for the padding.
            body.truncate(body_left.min(body.len() as u64) as usize);
            body_left -= body.len() as u64;
            let data = plain.limit().min(body.len() as u64) as usize;
            let (data, padding) = body.split_at_mut(data);
            plain.read_exact(data).map_err(Error::Input)?;
            padding.fill(0);

            if first {
                if let Some(before_erasing) = before_erasing.take() {
                    before_erasing();
                }
                self.spend(cell, end).map_err(Error::Erase)?;
            }
            // Erase the batch's cells before writing out anything that they
            // encrypt. Their MAC bytes are already zero, so one write is
            // enough: however it is cut off, the cells are never used again.
            self.read(start, pad).map_err(Error::Pad)?;
            self.zero(start, pad.len()).map_err(Error::Erase)?;
            self.file.sync_data().map_err(Error::Erase)?;
            xor(&mut body, pad);
            tagger.update(&body);
            if first {
                let offset = &cell.to_le_bytes()[..format.offset_len()];
                output.write_all(offset).map_err(Error::Output)?;
            }
            output.write_all(&body).map_err(Error::Output)?;
        }
        output.write_all(&tagger.finish()).map_err(Error::Output)?;
        output.flush().map_err(Error::Output)
    }

    /// Decrypts the message in the rest of `input`, in three steps:
    ///
    /// 1. Authenticates it, by reading and decrypting all of it with the
    ///    data discarded. Nothing is written until the tag is verified.
    /// 2. Reads it again, writes its data to `output`, and flushes `output`.
    /// 3. Erases the pad that it used (see [Erasure](crate#erasure)).
    ///
    /// The message is decrypted at `cell` if one is given. Otherwise an
    /// unordered message is decrypted at the offset that it states (see
    /// [`Format::stated_offset`]), and a sequential one at [`Pad::offset`].
    /// Giving a `cell` lets a caller search for the cell where a message
    /// belongs: the tag covers the cell where the message is tried, not the
    /// offset that it states, so a message is authentic at one cell at most.
    /// [`Pad::is_erased`] tells such a caller which cells to skip.
    ///
    /// Until the tag is verified, no usable pad is erased and [`Pad::offset`]
    /// doesn't move, so a forgery, or a try at the wrong cell, changes
    /// nothing that matters.
    ///
    /// Nothing else may write to the input or the pad during the call: both
    /// are read twice. The tag is checked both times, so an input that
    /// changes in between is caught ([`Error::Changed`]), though step 2 may
    /// have written data that isn't authentic by then. No tag covers the
    /// pad's encryption bytes: if those change in between, step 2 writes
    /// wrong data, and only notices if a cell of the message was erased or
    /// the length that the message states changed.
    ///
    /// A message with an erased cell is refused, and the interrupted erasure
    /// that left it is finished. See [`Error`] for that, and for what any
    /// other failure leaves.
    pub fn decrypt<I: Read + Seek, O: Write>(
        &mut self,
        cell: Option<u32>,
        input: I,
        output: O,
        format: Format,
    ) -> Result<(), Error> {
        self.decrypt_with(cell, input, output, format, || ())
    }

    /// [`Pad::decrypt`], for a caller that has to know when the message's
    /// pad is about to go: one that puts off a signal from then on, say.
    ///
    /// `before_erasing` is called once, just before the pad of a message
    /// whose tag has verified starts to be erased, and before [`Pad::offset`]
    /// moves. That is after step 2, or instead of it for a message that was
    /// decrypted before ([`Error::AlreadyDecrypted`]), whose interrupted
    /// erasure is finished without anything being written. It isn't called
    /// for a message that isn't authentic, even one whose partly erased
    /// cells are erased further ([`Error::Erased`]): being cut off there
    /// costs nothing.
    pub fn decrypt_with<I: Read + Seek, O: Write>(
        &mut self,
        cell: Option<u32>,
        mut input: I,
        mut output: O,
        format: Format,
        before_erasing: impl FnOnce(),
    ) -> Result<(), Error> {
        let len = remaining(&mut input).map_err(Error::Input)?;
        let min = format.overhead();
        let held = len.checked_sub(min).ok_or(Error::TooShort { len, min })?;
        let mut carried = vec![0u8; format.offset_len()];
        input.read_exact(&mut carried).map_err(Error::Input)?;
        let stated = format.stated_offset(&carried);
        let cell = cell.or(stated).unwrap_or(self.offset);
        let body_len = held + LENGTH_LEN as u64;
        let end = self.fit(cell, body_len)?;
        let mac_key = self.mac_key(cell);
        if let Err(Error::Erased { .. }) = mac_key {
            // The message can't be authenticated, so only cells that are
            // already erased are erased further.
            self.finish(cell, end).map_err(Error::Pad)?;
        }
        let tagger = Tagger::new(&mac_key?, format, cell);
        let body_at = input.stream_position().map_err(Error::Input)?;

        let opened = self.open(tagger.clone(), cell, end, body_len, &mut input, io::sink())?;
        if !opened.authentic {
            return Err(Error::NotAuthentic);
        }
        if let Some(gone) = opened.erased {
            // The message is authentic, so all of these cells are spent:
            // finish the interrupted erasure that left one of them erased.
            before_erasing();
            self.erase(cell, end).map_err(Error::Pad)?;
            return Err(Error::AlreadyDecrypted { cell: gone });
        }
        let stated = opened.stated;
        if u64::from(stated) > held {
            return Err(Error::BadLength { stated, held });
        }

        input.seek(SeekFrom::Start(body_at)).map_err(Error::Input)?;
        let again = match self.open(tagger, cell, end, body_len, &mut input, &mut output) {
            // The first reading got to the end, so the input is shorter now.
            Err(Error::Input(error)) if error.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(Error::Changed);
            }
            again => again?,
        };
        if again != opened {
            return Err(Error::Changed);
        }
        output.flush().map_err(Error::Output)?;

        before_erasing();
        self.erase(cell, end).map_err(Error::Erase)
    }

    /// Whether `cell` is erased (see [Erasure](crate#erasure)), so that
    /// [`Pad::decrypt`] refuses any message there with [`Error::Erased`].
    ///
    /// Reads only the cell's MAC bytes, and changes nothing. A caller that
    /// searches for the cell where a message belongs can ask this first, and
    /// skip an erased cell without the cost of [`Pad::decrypt`], which goes
    /// over every cell that the message would use there to finish an
    /// interrupted erasure.
    ///
    /// Fails with [`Error::NoRoom`] if `cell` isn't one of the pad's whole
    /// cells.
    pub fn is_erased(&mut self, cell: u32) -> Result<bool, Error> {
        // One cell is what the shortest message needs.
        self.fit(cell, 1)?;
        match self.mac_key(cell) {
            Ok(_) => Ok(false),
            Err(Error::Erased { .. }) => Ok(true),
            Err(error) => Err(error),
        }
    }

    /// Reads the `body_len`-byte body and the tag of the message in the
    /// cells `cell..end` from `input`, and writes the data to `output`: as
    /// much of it as the message states, or as it holds if that is less.
    /// `tagger` has covered what precedes the body. Changes nothing in the
    /// pad.
    ///
    /// What this writes is unauthenticated until it returns.
    ///
    /// Decrypting stops at the first batch with an erased cell, but the body
    /// is still read to its end, so that the tag can be checked.
    fn open<I: Read, O: Write>(
        &mut self,
        mut tagger: Tagger,
        cell: u32,
        end: u32,
        body_len: u64,
        input: &mut I,
        mut output: O,
    ) -> Result<Opened, Error> {
        let mut pad = vec![0u8; batch(cell, end) * CELL_LEN];
        let mut body = vec![0u8; batch(cell, end) * CELL_BODY];
        let mut erased = None;
        let mut stated = 0;
        let (mut data_left, mut body_left) = (0, body_len);
        for start in (cell..end).step_by(BATCH) {
            let first = start == cell;
            let pad = &mut pad[..batch(start, end) * CELL_LEN];
            body.truncate(body_left.min(body.len() as u64) as usize);
            body_left -= body.len() as u64;
            input.read_exact(&mut body).map_err(Error::Input)?;
            tagger.update(&body);
            if erased.is_none() {
                self.read(start, pad).map_err(Error::Pad)?;
                erased = first_erased(start, pad);
            }
            if erased.is_some() {
                continue;
            }
            xor(&mut body, pad);
            let mut data = &body[..];
            if first && let Some((length, rest)) = data.split_first_chunk() {
                stated = u32::from_le_bytes(*length);
                data_left = u64::from(stated);
                data = rest;
            }
            let data = &data[..data_left.min(data.len() as u64) as usize];
            data_left -= data.len() as u64;
            output.write_all(data).map_err(Error::Output)?;
        }
        let mut received = [0u8; TAG_LEN];
        input.read_exact(&mut received).map_err(Error::Input)?;
        Ok(Opened {
            authentic: tagger.finish().ct_eq(&received).into(),
            erased,
            stated,
        })
    }

    /// The cell after a message at `cell` whose body is `body_len` bytes.
    /// Fails unless the pad has all of the message's cells.
    fn fit(&mut self, cell: u32, body_len: u64) -> Result<u32, Error> {
        let cells = body_len.div_ceil(CELL_BODY as u64);
        let pad_cells = usable_cells(self.file.seek(SeekFrom::End(0)).map_err(Error::Pad)?);
        let end = u32::try_from(u64::from(cell).saturating_add(cells)).ok();
        end.filter(|&end| end <= pad_cells).ok_or(Error::NoRoom {
            cell,
            cells,
            pad_cells,
        })
    }

    fn mac_key(&mut self, cell: u32) -> Result<[u8; MAC_KEY_LEN], Error> {
        let mut mac_key = [0u8; MAC_KEY_LEN];
        self.read(cell, &mut mac_key).map_err(Error::Pad)?;
        if is_erased(&mac_key) {
            return Err(Error::Erased { cell });
        }
        Ok(mac_key)
    }

    fn read(&mut self, cell: u32, pad: &mut [u8]) -> io::Result<()> {
        self.file.seek(SeekFrom::Start(start_of(cell)))?;
        self.file.read_exact(pad)
    }

    /// Zeroes `len` bytes of the pad from the start of `cell`: a batch of
    /// cells at most.
    fn zero(&mut self, cell: u32, len: usize) -> io::Result<()> {
        self.file.seek(SeekFrom::Start(start_of(cell)))?;
        self.file.write_all(&ZEROS[..len])
    }

    /// Zeroes the MAC bytes of the cells `start..end`, the first cell's
    /// last, once the others' are synced (see [Erasure](crate#erasure) for
    /// why). Moves [`Pad::offset`] past the cells first.
    ///
    /// Then reads the first cell's MAC bytes back (see [`Pad::zeroed`]), so
    /// that nothing is released on the strength of an erasure that didn't
    /// happen.
    fn spend(&mut self, start: u32, end: u32) -> io::Result<()> {
        self.offset = self.offset.max(end);
        self.in_place(|pad| {
            for cell in (start + 1..end).rev() {
                pad.zero(cell, MAC_KEY_LEN)?;
            }
            if end - start > 1 {
                pad.file.sync_data()?;
            }
            pad.zero(start, MAC_KEY_LEN)?;
            pad.file.sync_data()?;
            pad.zeroed(start, MAC_KEY_LEN)
        })
    }

    /// Zeroes the cells `start..end`: first their MAC bytes (see
    /// [`Pad::spend`]), then everything.
    fn erase(&mut self, start: u32, end: u32) -> io::Result<()> {
        self.spend(start, end)?;
        for cell in (start..end).step_by(BATCH) {
            self.zero(cell, batch(cell, end) * CELL_LEN)?;
        }
        self.file.sync_all()
    }

    /// Zeroes the rest of each cell in `start..end` that is erased but not
    /// yet all zeros, as an interrupted erasure leaves cells.
    ///
    /// Safe even for a message that can't be authenticated: an erased cell
    /// is never used, so this removes no usable pad.
    fn finish(&mut self, start: u32, end: u32) -> io::Result<()> {
        self.in_place(|pad| {
            let mut bytes = [0u8; CELL_LEN];
            let mut finished = None;
            for cell in start..end {
                pad.read(cell, &mut bytes)?;
                if is_erased(&bytes) && bytes.iter().any(|&byte| byte != 0) {
                    pad.zero(cell, CELL_LEN)?;
                    finished = Some(cell);
                }
            }
            if let Some(last) = finished {
                pad.file.sync_all()?;
                pad.zeroed(last, CELL_LEN)?;
            }
            Ok(())
        })
    }

    /// Runs `erasure`, then truncates the file to its original length if it
    /// grew. A file in append mode grows because the zeros go to its end
    /// (see [`Pad::file`]), where they could complete a partial cell: one
    /// whose MAC bytes are pad, and which encrypts with zeros.
    fn in_place(&mut self, erasure: impl FnOnce(&mut Pad) -> io::Result<()>) -> io::Result<()> {
        let len = self.file.seek(SeekFrom::End(0))?;
        let erased = erasure(self);
        let cut_back = match self.file.seek(SeekFrom::End(0)) {
            Ok(now) if now > len => self.file.set_len(len).and_then(|()| self.file.sync_all()),
            now => now.map(drop),
        };
        // The erasure's own error says what went wrong. Not every file can
        // be truncated, and one that can't is no worse off than it was.
        erased.and(cut_back)
    }

    /// Fails unless the first `len` bytes of `cell` (a cell at most), which
    /// were just zeroed, read back as zeros. A file in append mode puts them
    /// elsewhere (see [`Pad::file`]).
    fn zeroed(&mut self, cell: u32, len: usize) -> io::Result<()> {
        let mut pad = [0u8; CELL_LEN];
        self.read(cell, &mut pad[..len])?;
        if pad != [0; CELL_LEN] {
            return Err(io::Error::other(
                "the pad still holds what was overwritten with zeros: is its file open in \
                 append mode?",
            ));
        }
        Ok(())
    }
}

/// The result of [`Pad::open`].
#[derive(PartialEq, Eq)]
struct Opened {
    authentic: bool,
    /// The message's first erased cell, if any. Nothing was decrypted from
    /// its batch on.
    erased: Option<u32>,
    /// The size of the data that the message states. Zero if a cell of its
    /// first batch is erased.
    stated: u32,
}

/// The byte position in a pad where the cell numbered `cell` starts.
pub fn start_of(cell: u32) -> u64 {
    u64::from(cell) * CELL_LEN as u64
}

/// The number of cells that messages can use in a pad of `pad_len` bytes:
/// its whole cells, up to `u32::MAX` of them (see [`MAX_PAD_LEN`]).
pub fn usable_cells(pad_len: u64) -> u32 {
    u32::try_from(pad_len / CELL_LEN as u64).unwrap_or(u32::MAX)
}

/// The number of cells in the batch that starts at `start`, of a message
/// that ends before `end`.
fn batch(start: u32, end: u32) -> usize {
    ((end - start) as usize).min(BATCH)
}

/// Whether a cell is erased: its MAC bytes are all zero, whatever the rest
/// of it holds. `cell` may be just those bytes. Panics if it is shorter.
///
/// A cell of random pad tests as erased with probability 2^-256.
pub fn is_erased(cell: &[u8]) -> bool {
    cell[..MAC_KEY_LEN].iter().all(|&byte| byte == 0)
}

/// The first erased cell among `cells`, which are whole cells from the cell
/// numbered `start` on.
fn first_erased(start: u32, cells: &[u8]) -> Option<u32> {
    let mut cells = cells.chunks(CELL_LEN);
    cells.position(is_erased).map(|index| start + index as u32)
}

/// XORs `body` with the encryption bytes of `cells`, in order. `cells` are
/// whole cells, and at least as many as `body` takes.
fn xor(body: &mut [u8], cells: &[u8]) {
    for (block, cell) in body.chunks_mut(CELL_BODY).zip(cells.chunks(CELL_LEN)) {
        for (byte, pad) in block.iter_mut().zip(&cell[MAC_KEY_LEN..]) {
            *byte ^= pad;
        }
    }
}

fn remaining<S: Seek>(stream: &mut S) -> io::Result<u64> {
    let at = stream.stream_position()?;
    let end = stream.seek(SeekFrom::End(0))?;
    stream.seek(SeekFrom::Start(at))?;
    Ok(end.saturating_sub(at))
}

/// Computes the Wegman-Carter tag of a message as the message goes by:
/// `(H_r(sealed) + s) mod 2^128`, where `H_r` is the Poly1305 polynomial
/// hash, `r` and `s` are the two halves of the MAC key, and `sealed` is the
/// format's code, the offset, and the body.
///
/// With a truly random one-time key, each forgery attempt succeeds with
/// probability at most `8 * ceil(L / 16) / 2^106`, whatever the forger can
/// compute, where `L` is the length of `sealed` for the genuine message or
/// for the forgery, whichever is longer. The forger chooses the forgery's
/// length, but a message that doesn't fit in the pad is refused before its
/// tag is checked, so the pad's size bounds `L`.
#[derive(Clone)]
struct Tagger {
    hash: Poly1305,
    /// Bytes that aren't hashed yet: less than a block between calls.
    pending: Vec<u8>,
}

impl Tagger {
    fn new(mac_key: &[u8; MAC_KEY_LEN], format: Format, cell: u32) -> Tagger {
        let hash = Poly1305::new(mac_key.into());
        let pending = [&[format as u8][..], &cell.to_le_bytes()].concat();
        Tagger { hash, pending }
    }

    /// Adds `bytes` to what the tag covers. How they are split between
    /// calls makes no difference.
    fn update(&mut self, bytes: &[u8]) {
        self.pending.extend_from_slice(bytes);
        let (blocks, rest) = Block::slice_as_chunks(&self.pending);
        self.hash.update(blocks);
        self.pending.drain(..self.pending.len() - rest.len());
    }

    fn finish(self) -> [u8; TAG_LEN] {
        self.hash.compute_unpadded(&self.pending).into()
    }
}
