//! Message formats. All integers are little-endian `u32`.
//!
//! Unordered (default):
//! ```text
//! offset || E( length || data || padding ) || tag
//! ```
//!
//! Sequential (the receiver tracks the offset):
//! ```text
//! E( length || data || padding ) || tag
//! ```
//!
//! Neither format identifies itself: the receiver has to know which it is.
//! As text (see [`Form`]), a message is preceded by its format code, which is
//! 1 for unordered and 2 for sequential:
//! ```text
//! format || message
//! ```
//!
//! `offset` is the number of the cell that the message starts at, from 0: it
//! counts cells, not bytes. `length` is the size of the data in bytes. The
//! `u32` fields limit a key to [`MAX_KEY_LEN`] bytes and a message's data to
//! [`MAX_DATA_LEN`].
//!
//! `keys.toml` counts in cells too (see [`Span::end_cell`]), as does all code
//! in between (see [`Span`]). Byte offsets appear only in key file I/O, at
//! `--offset`, and in program output (see [`cell_offset`]).
//!
//! The pad is divided into cells of [`CELL_LEN`] bytes. The first
//! [`mac::KEY_LEN`] bytes of every cell are only ever used as a MAC key and
//! the rest only for encryption, so a pad byte's use depends only on its
//! position:
//! ```text
//! |<------------ cell ------------>|<------------ cell ------------>|
//! | MAC key | encryption           | MAC key | encryption           |
//! ```
//!
//! A message starts on a cell boundary and uses a whole number of cells:
//! ```text
//! first 32 bytes of its first cell  one-time MAC key (see `mac`)
//! encryption bytes of its cells     XORed with the body: E(x)
//! ```
//! The MAC bytes of its second and later cells are never used.
//!
//! The MAC's security depends on this separation. Pad bytes that encrypted
//! known plaintext (e.g. the null padding) are known to anyone who sees the
//! ciphertext, so they must never be accepted as a MAC key. MAC keys are
//! only ever taken from cell boundaries, where no encryption byte can be,
//! and an offset can't name any other place: it counts cells.
//!
//! Padding is null bytes that round up the length of the whole message
//! (offset if any, length, data and tag): as Padmé does, or to a multiple of
//! 64 bytes if it is short, or to a multiple of a block size chosen by the
//! sender (see [`Padding`]). `tag` is the 16-byte Wegman-Carter tag over the
//! format code, the offset and the ciphertext (see [`tag`]).

use crate::mac::{self, Poly1305, TAG_LEN};
use anyhow::{Result, anyhow, bail};
use std::num::NonZeroU64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Unordered,
    Sequential,
}

impl Format {
    pub fn sequential_if(sequential: bool) -> Format {
        if sequential {
            Format::Sequential
        } else {
            Format::Unordered
        }
    }

    /// Wire identifier: covered by the tag, and the first byte of a message
    /// as text (see [`Form`]).
    pub fn code(self) -> u8 {
        match self {
            Format::Unordered => 1,
            Format::Sequential => 2,
        }
    }

    fn from_code(code: u8) -> Option<Format> {
        [Format::Unordered, Format::Sequential]
            .into_iter()
            .find(|format| format.code() == code)
    }

    /// Splits the contents of a text block (see [`Form::Text`]) into the
    /// format that the leading code states and the sealed message after it.
    ///
    /// The code is untrusted, and only selects how the message is parsed: the
    /// tag covers the format, so a message parsed as the wrong one fails
    /// authentication.
    pub fn stated_in(contents: &[u8]) -> Result<(Format, &[u8])> {
        let Some((&code, sealed)) = contents.split_first() else {
            bail!("the block is empty");
        };
        let Some(format) = Format::from_code(code) else {
            bail!(
                "message doesn't state its format: its first byte is {code}, not {unordered} \
                 (unordered) or {sequential} (sequential)",
                unordered = Format::Unordered.code(),
                sequential = Format::Sequential.code(),
            );
        };
        Ok((format, sealed))
    }

    pub fn offset_len(self) -> usize {
        match self {
            Format::Unordered => OFFSET_LEN,
            Format::Sequential => 0,
        }
    }

    pub fn sealed_len(self, body_len: u64) -> Result<u64> {
        body_len
            .checked_add((self.offset_len() + TAG_LEN) as u64)
            .ok_or_else(|| anyhow!("message is too large"))
    }
}

/// How a sealed message is written out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    /// The sealed message alone.
    Binary,
    /// The contents of a text block (see `armor` and `paper`): the format
    /// code (see [`Format::code`]), then the sealed message.
    ///
    /// A block holds a multiple of `multiple` bytes (a base64 group, or a
    /// paper line), so the padding is extended until the code and the message
    /// together are such a multiple (see [`built_len`]).
    Text { multiple: u64 },
}

impl Form {
    fn code_len(self) -> usize {
        match self {
            Form::Binary => 0,
            Form::Text { .. } => CODE_LEN,
        }
    }

    fn multiple(self) -> u64 {
        match self {
            Form::Binary => 1,
            Form::Text { multiple } => multiple,
        }
    }

    pub fn written_len(self, format: Format, body_len: u64) -> Result<u64> {
        format
            .sealed_len(body_len)?
            .checked_add(self.code_len() as u64)
            .ok_or_else(|| anyhow!("message is too large"))
    }
}

/// Size of the format code that precedes a message as text.
const CODE_LEN: usize = 1;

/// Size of an unordered message's leading offset: a `u32` of cells.
const OFFSET_LEN: usize = 4;

/// Size of the encrypted header: the data's length, a `u32` of bytes.
const HEADER_LEN: usize = 4;

/// The most data that a message holds, in bytes: the header's `u32` limit.
const MAX_DATA_LEN: u64 = u32::MAX as u64;

/// Cell size, in bytes. Larger cells waste less pad on long messages
/// (overhead `mac::KEY_LEN / CELL_LEN`) and more on short ones (a message
/// uses at least one cell). Part of the format: both sides must agree.
pub const CELL_LEN: usize = 1024;

/// The largest key, in bytes: `u32::MAX` cells, so that every cell boundary
/// in it, its end included, is an offset that fits in a `u32` of cells.
pub const MAX_KEY_LEN: u64 = u32::MAX as u64 * CELL_LEN as u64;

/// Encryption bytes per cell, after the leading MAC key.
pub const CELL_BODY: usize = CELL_LEN - mac::KEY_LEN;

/// Byte offset of the cell boundary numbered `cell`: where that cell starts.
pub fn cell_offset(cell: u32) -> u64 {
    u64::from(cell) * CELL_LEN as u64
}

/// Cells used by a message with a `body_len`-byte encrypted body. At least
/// one: every message takes its MAC key from its first cell.
fn cells_for(body_len: u64) -> u64 {
    body_len.div_ceil(CELL_BODY as u64).max(1)
}

/// The pad one message uses: a whole number of cells.
///
/// Everything that reads or destroys message pad takes a `Span`. It holds a
/// starting cell, not a byte offset, so it can only start on a cell boundary,
/// whatever a message claims. [`Span::new`] is the only constructor, so every
/// span also lies within the largest key ([`MAX_KEY_LEN`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    cell: u32,
    body_len: u64,
    end_cell: u32,
}

impl Span {
    /// The span of a message that starts at `cell` with a `body_len`-byte
    /// encrypted body: as many cells as hold that body, and at least one.
    ///
    /// Errors if the message would end past the largest key
    /// ([`MAX_KEY_LEN`]), where its end cell wouldn't fit in a `u32`.
    pub fn new(cell: u32, body_len: u64) -> Result<Span> {
        let end_cell = u32::try_from(cells_for(body_len))
            .ok()
            .and_then(|cells| cell.checked_add(cells));
        let Some(end_cell) = end_cell else {
            bail!(
                "a message at offset {offset} would end beyond the largest possible key \
                 ({MAX_KEY_LEN} bytes)",
                offset = cell_offset(cell)
            );
        };
        Ok(Span {
            cell,
            body_len,
            end_cell,
        })
    }

    /// The message's first cell: the offset as an unordered message states
    /// it, and as the tag of either format covers it.
    pub fn cell(&self) -> u32 {
        self.cell
    }

    /// The cell after the message's last, where the next message starts: the
    /// offset as `keys.toml` records it.
    pub fn end_cell(&self) -> u32 {
        self.end_cell
    }

    pub fn cells(&self) -> u32 {
        self.end_cell - self.cell
    }

    pub fn body_len(&self) -> u64 {
        self.body_len
    }

    /// Start of the message's pad in the key, in bytes.
    pub fn offset(&self) -> u64 {
        cell_offset(self.cell)
    }

    /// Pad consumed, in bytes: the message's whole cells.
    pub fn pad_len(&self) -> u64 {
        cell_offset(self.cells())
    }

    /// End of the message's pad in the key, in bytes.
    pub fn end(&self) -> u64 {
        cell_offset(self.end_cell)
    }
}

/// A message shorter than this is padded to a multiple of [`SHORT_BLOCK`]
/// bytes, and any other as Padmé pads it.
const SHORT_LEN: u64 = 2048;

/// The multiple that a short message is padded to: Padmé's own for lengths
/// from half of [`SHORT_LEN`], below which Padmé's would be finer.
const SHORT_BLOCK: u64 = 64;

/// The number of low bits that Padmé leaves zero in the padded length of
/// `len` bytes: E - S, where E = floor(log2(len)) and
/// S = floor(log2(E)) + 1. `len` must be at least 2. See
/// <https://lbarman.ch/blog/padme/>.
fn padme_zero_bits(len: u64) -> u32 {
    let e = len.ilog2();
    let s = e.ilog2() + 1;
    e - s
}

/// How padding rounds up the length of a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Padding {
    /// The default rule: see [`Padding::padded_len`].
    Padme,
    /// `--padding`: to a multiple of this many bytes. 1 means no padding.
    Block(NonZeroU64),
}

impl Padding {
    pub fn from_block(block: Option<NonZeroU64>) -> Padding {
        block.map_or(Padding::Padme, Padding::Block)
    }

    /// The length that a sealed message of `len` unpadded bytes is padded to.
    /// `len` includes the fixed-size parts (offset, header, tag), so that it
    /// is the message's length that comes out round.
    ///
    /// [`Padding::Padme`] rounds a length from [`SHORT_LEN`] on up until its
    /// low [`padme_zero_bits`] bits are zero: to a multiple of 128 bytes at
    /// first, and coarser as the length grows. That leaves an observer few
    /// lengths to tell apart, and adds less than 1/16. A shorter length is
    /// rounded up to a multiple of [`SHORT_BLOCK`] bytes.
    fn padded_len(self, len: u64) -> Result<u64> {
        let multiple = match self {
            Padding::Padme if len < SHORT_LEN => SHORT_BLOCK,
            Padding::Padme => 1 << padme_zero_bits(len),
            Padding::Block(block) => block.get(),
        };
        len.checked_next_multiple_of(multiple)
            .ok_or_else(|| anyhow!("message is too large"))
    }
}

/// Size of the body for `data_len` bytes of data: the header, the data, and
/// null bytes that round the sealed message's length in `format` up as
/// `padding` says (see [`Padding`]), then extend it to what `form` takes (see
/// [`Form::Text`]). `padding` rounds the sealed message alone: the format
/// code only counts towards the text multiple.
///
/// Errors if `data_len` exceeds [`MAX_DATA_LEN`], or on overflow.
///
/// Separate from [`build_body`], so that a message can be checked against
/// the pad it needs before anything of its size is allocated.
pub fn built_len(data_len: u64, format: Format, padding: Padding, form: Form) -> Result<u64> {
    if data_len > MAX_DATA_LEN {
        bail!("message is too large: {data_len} bytes of data, and the limit is {MAX_DATA_LEN}");
    }
    // The tag and any offset count towards the length that is rounded up, but
    // aren't part of the body.
    let overhead = (format.offset_len() + TAG_LEN) as u64;
    // Can't overflow: `data_len` is at most `MAX_DATA_LEN`.
    let unpadded = overhead + HEADER_LEN as u64 + data_len;
    let code_len = form.code_len() as u64;
    let written_len = padding
        .padded_len(unpadded)?
        .checked_add(code_len)
        .and_then(|written_len| written_len.checked_next_multiple_of(form.multiple()))
        .ok_or_else(|| anyhow!("message is too large"))?;
    Ok(written_len - code_len - overhead)
}

/// Builds the plaintext body: header, data, and null bytes up to `body_len`,
/// which is the [`built_len`] of the data.
pub fn build_body(data: &[u8], body_len: u64) -> Result<Vec<u8>> {
    let total = usize::try_from(body_len).map_err(|_| anyhow!("message is too large"))?;
    let data_len = u32::try_from(data.len()).map_err(|_| anyhow!("message is too large"))?;
    assert!(
        total >= HEADER_LEN + data.len(),
        "the body has no room for the data"
    );
    let mut body = Vec::with_capacity(total);
    body.extend_from_slice(&data_len.to_le_bytes());
    body.extend_from_slice(data);
    body.resize(total, 0);
    Ok(body)
}

/// Returns the data in the decrypted body of an authenticated message,
/// ignoring the padding after it.
///
/// Errors if the body has no header, or less data than its header says.
pub fn parse_body(body: &[u8]) -> Result<&[u8]> {
    let Some((declared_len, rest)) = body.split_first_chunk::<HEADER_LEN>() else {
        bail!(
            "message is too short to state its data's length ({} of {HEADER_LEN} bytes)",
            body.len()
        );
    };
    let declared_len = u32::from_le_bytes(*declared_len);
    let data = usize::try_from(declared_len)
        .ok()
        .and_then(|len| rest.get(..len));
    data.ok_or_else(|| {
        anyhow!(
            "message is shorter than the data length it states ({} of {declared_len} bytes)",
            rest.len()
        )
    })
}

/// The message tag: the one-time MAC (see [`mac`]) of a 5-byte header and the
/// ciphertext. The header is the format code (1 byte) and the offset in cells
/// (`cell`, a little-endian `u32`), so a message can't be replayed as the
/// other format or at another offset.
pub fn tag(
    mac_key: &[u8; mac::KEY_LEN],
    format: Format,
    cell: u32,
    ciphertext: &[u8],
) -> [u8; TAG_LEN] {
    let mut header = [0u8; 1 + OFFSET_LEN];
    header[0] = format.code();
    header[1..].copy_from_slice(&cell.to_le_bytes());
    let mut mac = Poly1305::new(mac_key);
    mac.update(&header);
    mac.update(ciphertext);
    mac.finish()
}

/// Assembles a message for sending: `ciphertext` (a body XORed with the
/// encryption bytes of `span`) followed by its tag and, in the unordered
/// format, preceded by its offset in cells. As text (see [`Form::Text`]),
/// all of that is preceded by the format code. `mac_key` is the MAC key of
/// `span`'s first cell.
///
/// Panics unless the body was built for `form` (see [`built_len`]) and is
/// the length that `span` was made for.
pub fn seal(
    format: Format,
    form: Form,
    span: Span,
    ciphertext: &[u8],
    mac_key: &[u8; mac::KEY_LEN],
) -> Vec<u8> {
    assert_eq!(
        span.body_len(),
        ciphertext.len() as u64,
        "the pad doesn't match the message"
    );
    let len = form.code_len() + format.offset_len() + ciphertext.len() + TAG_LEN;
    assert!(
        (len as u64).is_multiple_of(form.multiple()),
        "the body wasn't built for what the message is written as"
    );
    let mut message = Vec::with_capacity(len);
    if let Form::Text { .. } = form {
        message.push(format.code());
    }
    if format == Format::Unordered {
        message.extend_from_slice(&span.cell().to_le_bytes());
    }
    message.extend_from_slice(ciphertext);
    message.extend_from_slice(&tag(mac_key, format, span.cell(), ciphertext));
    message
}

/// A received message, split into ciphertext and tag, that hasn't been placed
/// in the key yet (see [`Unplaced::at`]). It may be tried at more than one
/// cell (see `decrypt --full-scan`).
#[derive(Clone, Copy, Debug)]
pub struct Unplaced<'a> {
    format: Format,
    ciphertext: &'a [u8],
    tag: &'a [u8; TAG_LEN],
}

impl<'a> Unplaced<'a> {
    /// Splits an unordered message, and returns it with the cell that it
    /// states.
    ///
    /// The stated offset is untrusted, so it must not get to choose which pad
    /// bytes act as the MAC key. It counts cells, so whatever it says, the
    /// message starts on a cell boundary.
    pub fn unordered(message: &'a [u8]) -> Result<(Unplaced<'a>, u32)> {
        let Some((cell, rest)) = message.split_first_chunk::<OFFSET_LEN>() else {
            bail!(
                "message is too short to have an offset ({} bytes)",
                message.len()
            );
        };
        let cell = u32::from_le_bytes(*cell);
        Ok((Unplaced::new(Format::Unordered, rest)?, cell))
    }

    pub fn sequential(message: &'a [u8]) -> Result<Unplaced<'a>> {
        Unplaced::new(Format::Sequential, message)
    }

    fn new(format: Format, sealed: &'a [u8]) -> Result<Unplaced<'a>> {
        let Some((ciphertext, tag)) = sealed.split_last_chunk::<TAG_LEN>() else {
            bail!(
                "message is too short to have a tag ({} bytes)",
                sealed.len()
            );
        };
        Ok(Unplaced {
            format,
            ciphertext,
            tag,
        })
    }

    pub fn cells(&self) -> u64 {
        cells_for(self.ciphertext.len() as u64)
    }

    /// Places the message at `cell`. Errors if no message of its size can
    /// start there (see [`Span::new`]).
    ///
    /// Placing a message doesn't make it authentic there. Its tag covers its
    /// offset, so it is authentic in one place at most (see
    /// [`Placed::is_authentic`]).
    pub fn at(&self, cell: u32) -> Result<Placed<'a>> {
        Ok(Placed {
            message: *self,
            span: Span::new(cell, self.ciphertext.len() as u64)?,
        })
    }
}

#[derive(Debug)]
pub struct Placed<'a> {
    message: Unplaced<'a>,
    span: Span,
}

impl<'a> Placed<'a> {
    pub fn span(&self) -> Span {
        self.span
    }

    pub fn ciphertext(&self) -> &'a [u8] {
        self.message.ciphertext
    }

    /// Verifies the tag over the ciphertext, format and offset. `mac_key` is
    /// the MAC key of the message's first cell. Nothing in a message may be
    /// trusted or decrypted until this returns true.
    pub fn is_authentic(&self, mac_key: &[u8; mac::KEY_LEN]) -> bool {
        let Unplaced {
            format,
            ciphertext,
            tag: received,
        } = self.message;
        let expected = tag(mac_key, format, self.span.cell(), ciphertext);
        mac::tags_equal(&expected, received)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An unordered message, placed at the cell that it states.
    fn unordered(message: &[u8]) -> Result<Placed<'_>> {
        let (message, cell) = Unplaced::unordered(message)?;
        message.at(cell)
    }

    fn sequential(message: &[u8], cell: u32) -> Result<Placed<'_>> {
        Unplaced::sequential(message)?.at(cell)
    }

    const FORMATS: [Format; 2] = [Format::Unordered, Format::Sequential];

    fn block(len: u64) -> Padding {
        Padding::Block(NonZeroU64::new(len).unwrap())
    }

    fn text(multiple: u64) -> Form {
        Form::Text { multiple }
    }

    fn body_in(format: Format, data: &[u8]) -> Vec<u8> {
        let len = built_len(data.len() as u64, format, Padding::Padme, Form::Binary).unwrap();
        build_body(data, len).unwrap()
    }

    fn body_of(data: &[u8]) -> Vec<u8> {
        body_in(Format::Unordered, data)
    }

    fn sealed_len(data_len: u64, format: Format, padding: Padding) -> u64 {
        let body_len = built_len(data_len, format, padding, Form::Binary).unwrap();
        format.sealed_len(body_len).unwrap()
    }

    #[test]
    fn layout_is_the_same_for_both_formats() {
        // The body of a 64-byte message, less the tag and any offset.
        for (format, body_len) in [
            (Format::Unordered, 64 - 16 - 4),
            (Format::Sequential, 64 - 16),
        ] {
            let body = body_in(format, b"hi");
            let mut expected = vec![2, 0, 0, 0, b'h', b'i'];
            expected.resize(body_len, 0);
            assert_eq!(body, expected, "{format:?}");
            assert_eq!(parse_body(&body).unwrap(), b"hi");
            assert_eq!(format.sealed_len(body.len() as u64).unwrap(), 64);
        }
    }

    #[test]
    fn next_message_starts_in_the_next_cell() {
        let end = |cell, body_len| Span::new(cell, body_len).ok().map(|span| span.end());
        assert_eq!(end(2, 13), Some(3072));
        assert_eq!(end(0, 0), Some(1024));
        assert_eq!(end(0, 992), Some(1024));
        assert_eq!(end(0, 993), Some(2048));
        assert_eq!(end(1, 3 * 992), Some(4096));
        assert_eq!(end(0, u64::MAX), None);

        // A message may end where the largest key does: its end cell still
        // fits in a `u32`.
        assert_eq!(MAX_KEY_LEN, 4_398_046_510_080);
        let last = u32::MAX - 1;
        assert_eq!(end(last, 992), Some(MAX_KEY_LEN));
        let span = Span::new(last, 992).unwrap();
        assert_eq!((span.cell(), span.end_cell()), (u32::MAX - 1, u32::MAX));
        assert_eq!(span.offset(), MAX_KEY_LEN - 1024);
        assert_eq!(cell_offset(u32::MAX), MAX_KEY_LEN);
        assert_eq!(end(last, 993), None);
        assert_eq!(end(u32::MAX, 1), None);
        let err = Span::new(u32::MAX, 1).unwrap_err().to_string();
        assert!(
            err.contains("a message at offset 4398046510080 would end beyond the largest"),
            "{err}"
        );
    }

    #[test]
    fn a_span_starts_on_a_cell_boundary() {
        let span = Span::new(3, 993).unwrap();
        assert_eq!(
            (span.offset(), span.body_len(), span.pad_len(), span.end()),
            (3072, 993, 2048, 5120)
        );
        assert_eq!((span.cell(), span.cells(), span.end_cell()), (3, 2, 5));
        assert_eq!((cell_offset(3), cell_offset(5)), (3072, 5120));
        let first = Span::new(0, 1).unwrap();
        assert_eq!((first.cell(), first.cells(), first.end_cell()), (0, 1, 1));
    }

    #[test]
    fn messages_use_whole_cells() {
        assert_eq!(CELL_BODY, 992);
        let cells = |body_len| Span::new(0, body_len).unwrap().cells();
        assert_eq!(cells(0), 1);
        assert_eq!(cells(1), 1);
        assert_eq!(cells(992), 1);
        assert_eq!(cells(993), 2);
        assert_eq!(cells(1984), 2);
        assert_eq!(cells(1985), 3);
        let pad_len = |body_len| Span::new(0, body_len).ok().map(|span| span.pad_len());
        assert_eq!(pad_len(993), Some(2048));
        assert_eq!(pad_len(u64::MAX), None);
        // The body of a message padded to 960 bytes fits in one cell. The next
        // padded length, 1024, needs a second.
        for (format, most) in [
            (Format::Unordered, 960 - 24),
            (Format::Sequential, 960 - 20),
        ] {
            let padded = |data_len| {
                pad_len(built_len(data_len, format, Padding::Padme, Form::Binary).unwrap())
            };
            assert_eq!(padded(0), Some(1024), "{format:?}");
            assert_eq!(padded(most), Some(1024), "{format:?}");
            assert_eq!(padded(most + 1), Some(2048), "{format:?}");
            // Unpadded, a cell holds 992 bytes: the header and 988 of data.
            let unpadded =
                |data_len| pad_len(built_len(data_len, format, block(1), Form::Binary).unwrap());
            assert_eq!(unpadded(988), Some(1024), "{format:?}");
            assert_eq!(unpadded(989), Some(2048), "{format:?}");
        }
    }

    #[test]
    fn short_messages_are_padded_to_a_multiple_of_64_bytes() {
        for (len, padded) in [
            (1, 64),
            // An empty message in either format: the shortest there are.
            (20, 64),
            (24, 64),
            (37, 64),
            (64, 64),
            (65, 128),
            (128, 128),
            (129, 192),
            (1000, 1024),
            (1024, 1024),
            (1025, 1088),
            (1984, 1984),
            (1985, 2048),
            (2047, 2048),
        ] {
            assert_eq!(
                Padding::Padme.padded_len(len).unwrap(),
                padded,
                "{len} bytes"
            );
        }
        for len in 1..SHORT_LEN {
            let padded = Padding::Padme.padded_len(len).unwrap();
            assert!(padded.is_multiple_of(64), "{len} bytes");
            assert!((len..len + 64).contains(&padded), "{len} bytes");
        }
    }

    #[test]
    fn padding_counts_what_is_of_a_fixed_size() {
        for (format, fixed) in [
            (Format::Unordered, 4 + 4 + 16),
            (Format::Sequential, 4 + 16),
        ] {
            assert_eq!(sealed_len(0, format, Padding::Padme), 64, "{format:?}");
            for (unpadded, padded) in [
                (64, 64),
                (65, 128),
                (128, 128),
                (129, 192),
                (1000, 1024),
                (1984, 1984),
                (1985, 2048),
                (2048, 2048),
                (2049, 2176),
                (4096, 4096),
                (4097, 4352),
                (1_000_000, 1_015_808),
            ] {
                let sealed_len = sealed_len(unpadded - fixed, format, Padding::Padme);
                assert_eq!(sealed_len, padded, "{format:?}, {unpadded} bytes");
            }
            for data_len in (0..5000).chain(65_000..66_000) {
                let sealed_len = sealed_len(data_len, format, Padding::Padme);
                let unpadded = data_len + fixed;
                assert_eq!(
                    sealed_len,
                    Padding::Padme.padded_len(unpadded).unwrap(),
                    "{data_len} bytes"
                );
                // `fixed - 4` is the tag and any offset: what isn't body.
                let body_len = built_len(data_len, format, Padding::Padme, Form::Binary).unwrap();
                assert_eq!(body_len, sealed_len - (fixed - 4), "{data_len} bytes");
                assert!(body_len >= 4 + data_len, "{data_len} bytes");
            }
        }
        // The formats differ in length only where the offset takes an
        // unordered message past a multiple.
        let lens = |data_len| FORMATS.map(|format| sealed_len(data_len, format, Padding::Padme));
        assert_eq!(lens(40), [64, 64]);
        assert_eq!(lens(41), [128, 64]);
        assert_eq!(lens(44), [128, 64]);
        assert_eq!(lens(45), [128, 128]);
    }

    #[test]
    fn a_block_size_overrides_the_rounding() {
        assert_eq!(Padding::from_block(None), Padding::Padme);
        assert_eq!(Padding::from_block(NonZeroU64::new(512)), block(512));

        for (format, fixed) in [(Format::Unordered, 24), (Format::Sequential, 20)] {
            for data_len in [0, 1, 40, 64, 1000, 5000] {
                let sealed_len = sealed_len(data_len, format, block(1));
                assert_eq!(sealed_len, fixed + data_len, "{format:?}, {data_len} bytes");
                let body_len = built_len(data_len, format, block(1), Form::Binary).unwrap();
                assert_eq!(body_len, 4 + data_len, "{format:?}, {data_len} bytes");
            }
            for size in [2, 7, 64, 100, 512, 1000, 4096, 1 << 20] {
                for data_len in [0, 1, 40, 41, 2047, 2048, 5000, 70_000, 1 << 21] {
                    let sealed_len = sealed_len(data_len, format, block(size));
                    let unpadded = fixed + data_len;
                    assert!(sealed_len.is_multiple_of(size), "{size}: {data_len} bytes");
                    assert!(
                        (unpadded..unpadded + size).contains(&sealed_len),
                        "{size}: {data_len} bytes"
                    );
                }
            }
            assert_eq!(sealed_len(0, format, block(512)), 512);
            assert_eq!(sealed_len(512 - fixed, format, block(512)), 512);
            assert_eq!(sealed_len(513 - fixed, format, block(512)), 1024);
            assert_eq!(sealed_len(100_000, format, block(512)), 100_352);

            let len = built_len(3, format, block(100), Form::Binary).unwrap();
            let body = build_body(b"abc", len).unwrap();
            assert_eq!(format.sealed_len(body.len() as u64).unwrap(), 100);
            assert!(body[7..].iter().all(|&b| b == 0));
            assert_eq!(parse_body(&body).unwrap(), b"abc");
            // The text extension is applied after the block: 100 bytes and
            // the format code are extended to 102, a multiple of 3.
            let len = built_len(3, format, block(100), text(3)).unwrap();
            assert_eq!(format.sealed_len(len).unwrap(), 101);
            assert_eq!(text(3).written_len(format, len).unwrap(), 102);
            let len = built_len(3, format, block(64), text(10)).unwrap();
            assert_eq!(format.sealed_len(len).unwrap(), 69);
            assert_eq!(text(10).written_len(format, len).unwrap(), 70);

            assert!(built_len(MAX_DATA_LEN, format, block(1), Form::Binary).is_ok());
            assert!(built_len(MAX_DATA_LEN + 1, format, block(1), Form::Binary).is_err());
            // A block longer than the message gives one block, however large.
            // It is `Span::new` that refuses a message too large for any key.
            for size in [1 << 40, 1 << 63, (1 << 63) + 1, u64::MAX] {
                for data_len in [0, 1, MAX_DATA_LEN] {
                    assert_eq!(sealed_len(data_len, format, block(size)), size);
                }
            }
            let largest = built_len(1, format, block(MAX_KEY_LEN), Form::Binary).unwrap();
            let err = Span::new(0, largest).unwrap_err().to_string();
            assert!(err.contains("beyond the largest possible key"), "{err}");
        }
    }

    #[test]
    fn longer_data_is_padded_as_padme_pads_it() {
        // Values from the reference implementation.
        for (len, padded) in [
            (2048, 2048),
            (2049, 2176),
            (2176, 2176),
            (2177, 2304),
            (4095, 4096),
            (4096, 4096),
            (4097, 4352),
            (5000, 5120),
            (65_535, 65_536),
            (65_537, 67_584),
            (1_000_000, 1_015_808),
            (1_000_000_000, 1_006_632_960),
            ((1 << 32) - 1, 1 << 32),
            ((1 << 32) + 1, (1 << 32) + (1 << 26)),
            ((1 << 62) + 1, (1 << 62) + (1 << 56)),
            (1 << 63, 1 << 63),
            ((1 << 63) + 1, (1 << 63) + (1 << 57)),
        ] {
            assert_eq!(
                Padding::Padme.padded_len(len).unwrap(),
                padded,
                "{len} bytes"
            );
        }
        // Padded lengths that overflow a `u64`.
        assert!(Padding::Padme.padded_len(u64::MAX - (1 << 57) + 2).is_err());
        assert!(Padding::Padme.padded_len(u64::MAX).is_err());

        // `SHORT_BLOCK` is Padmé's own multiple for 1024 to 2047 bytes. Below
        // that, Padmé's is finer.
        assert_eq!(1 << padme_zero_bits(2047), SHORT_BLOCK);
        assert_eq!(1 << padme_zero_bits(1024), SHORT_BLOCK);
        assert_eq!(1 << padme_zero_bits(1023), SHORT_BLOCK / 2);
        assert_eq!(1 << padme_zero_bits(SHORT_LEN), 2 * SHORT_BLOCK);

        let lens = (SHORT_LEN..70_000).chain((1 << 32) - 5000..(1 << 32) + 5000);
        let mut last = 0;
        for len in lens {
            let padded = Padding::Padme.padded_len(len).unwrap();
            // Padding adds less than 1/16.
            assert!(padded >= len && (padded - len) * 16 < len, "{len} bytes");
            assert!(padded >= last, "{len} bytes");
            last = padded;
            assert_eq!(
                Padding::Padme.padded_len(padded).unwrap(),
                padded,
                "{len} bytes"
            );
        }
        // There are 16 padded lengths from one power of two to the next, and
        // 32 from 65536 bytes.
        for (e, lengths) in [(11, 16), (15, 16), (16, 32), (20, 32)] {
            let mut padded: Vec<u64> = ((1u64 << e) + 1..=1 << (e + 1))
                .map(|len| Padding::Padme.padded_len(len).unwrap())
                .collect();
            padded.dedup();
            assert_eq!(padded.len(), lengths, "2^{e}");
        }
    }

    #[test]
    fn padding_is_null_bytes_after_the_data() {
        // An unordered message has 20 bytes around its body: 4 of offset and
        // 16 of tag.
        let body_len = |data_len| {
            built_len(data_len, Format::Unordered, Padding::Padme, Form::Binary).unwrap()
        };
        assert_eq!(body_len(0), 64 - 20);
        assert_eq!(body_len(37), 64 - 20);
        assert_eq!(body_len(65), 128 - 20);
        assert_eq!(body_len(3000), 3072 - 20);

        let body = body_of(b"abc");
        assert_eq!(body.len(), 64 - 20);
        assert_eq!(&body[4..7], b"abc");
        assert!(body[7..].iter().all(|&b| b == 0));
        assert_eq!(parse_body(&body).unwrap(), b"abc");
        // A message of a padded length gets no padding: 128 bytes, of which
        // 24 aren't data.
        let body = body_of(&[7; 104]);
        assert_eq!(body.len(), 4 + 104);
        assert_eq!(parse_body(&body).unwrap(), [7; 104]);
    }

    #[test]
    fn a_message_holds_what_its_header_can_say_the_length_of() {
        assert_eq!(MAX_DATA_LEN, 4_294_967_295);
        for format in FORMATS {
            // The limit is on the data alone: the padded message is longer.
            // This one is rounded up to a multiple of 2^26.
            let largest = built_len(MAX_DATA_LEN, format, Padding::Padme, Form::Binary).unwrap();
            assert_eq!(format.sealed_len(largest).unwrap(), (1 << 32) + (1 << 26));
            for len in [MAX_DATA_LEN + 1, 1 << 40, u64::MAX] {
                for padding in [Padding::Padme, block(1), block(64)] {
                    let err = built_len(len, format, padding, Form::Binary)
                        .unwrap_err()
                        .to_string();
                    assert!(err.contains("the limit is 4294967295"), "{len}: {err}");
                    assert!(built_len(len, format, padding, text(10)).is_err(), "{len}");
                }
            }
            let span = Span::new(0, largest).unwrap();
            assert!(span.end() < MAX_KEY_LEN / 100);
        }
    }

    #[test]
    fn padding_fills_out_the_message_as_text() {
        for format in FORMATS {
            for len in (0..300).chain([1000, 2047, 2048, 2049, 5000]) {
                let least = built_len(len, format, Padding::Padme, Form::Binary).unwrap();
                // The code isn't part of the length that padding rounds up:
                // with a multiple of 1, the body is the same as in binary.
                let padded = format.sealed_len(least).unwrap();
                assert_eq!(Form::Binary.written_len(format, least).unwrap(), padded);
                assert_eq!(
                    built_len(len, format, Padding::Padme, text(1)).unwrap(),
                    least
                );
                for multiple in [3, 10] {
                    let form = text(multiple);
                    let filled = built_len(len, format, Padding::Padme, form).unwrap();
                    assert!((least..least + multiple).contains(&filled));
                    let written_len = form.written_len(format, filled).unwrap();
                    assert_eq!(written_len, (1 + padded).next_multiple_of(multiple));
                    assert_eq!(format.sealed_len(filled).unwrap(), written_len - 1);

                    let data = vec![7; len as usize];
                    assert_eq!(body_in(format, &data).len() as u64, least);
                    let body = build_body(&data, filled).unwrap();
                    assert_eq!(body.len() as u64, filled);
                    assert!(body[4 + data.len()..].iter().all(|&b| b == 0));
                    assert_eq!(parse_body(&body).unwrap(), data);

                    let span = Span::new(0, filled).unwrap();
                    let written = seal(format, form, span, &body, &[7; 32]);
                    assert_eq!(written.len() as u64, written_len);
                }
            }
            // `built_len` allocates nothing, however large the body.
            let largest = built_len(MAX_DATA_LEN, format, Padding::Padme, Form::Binary).unwrap();
            assert_eq!(format.sealed_len(largest).unwrap(), (1 << 32) + (1 << 26));
            let filled = built_len(MAX_DATA_LEN, format, Padding::Padme, text(10)).unwrap();
            assert!((largest..largest + 10).contains(&filled));
            assert!(built_len(u64::MAX, format, Padding::Padme, Form::Binary).is_err());
            // A sealed length of `u64::MAX` leaves no room for the code or
            // for extension.
            let most = built_len(0, format, block(u64::MAX), Form::Binary).unwrap();
            assert_eq!(most, u64::MAX - 16 - format.offset_len() as u64);
            assert_eq!(format.sealed_len(most).unwrap(), u64::MAX);
            assert_eq!(Form::Binary.written_len(format, most).unwrap(), u64::MAX);
            for multiple in [1, 10] {
                assert!(built_len(0, format, block(u64::MAX), text(multiple)).is_err());
                assert!(text(multiple).written_len(format, most).is_err());
            }
        }
        // Either format is padded to 128 bytes, and needs 1 more to be 130
        // with its code. The body of a sequential message is 4 bytes longer:
        // it has no offset.
        let filled = |format| built_len(100, format, Padding::Padme, text(10)).unwrap();
        assert_eq!(filled(Format::Unordered), 129 - 20);
        assert_eq!(filled(Format::Sequential), 129 - 16);
        // Unpadded, they are 124 and 120 bytes, and both are extended to 130
        // with the code.
        let filled = |format| built_len(100, format, block(1), text(10)).unwrap();
        assert_eq!(filled(Format::Unordered), 129 - 20);
        assert_eq!(filled(Format::Sequential), 129 - 16);
        // With a byte less of data, a sequential message needs no extension:
        // 119 bytes and the code.
        let filled = |format| built_len(99, format, block(1), text(10)).unwrap();
        assert_eq!(filled(Format::Unordered), 129 - 20);
        assert_eq!(filled(Format::Sequential), 119 - 16);
    }

    #[test]
    fn a_body_holds_what_its_header_says() {
        for len in [0, 3] {
            let err = parse_body(&vec![0; len]).unwrap_err().to_string();
            assert!(
                err.contains("too short to state its data's length"),
                "{err}"
            );
        }
        assert_eq!(parse_body(&[0; 4]).unwrap(), b"");
        let mut body = body_of(b"truncated");
        assert_eq!(parse_body(&body).unwrap(), b"truncated");
        body.truncate(8);
        let err = parse_body(&body).unwrap_err().to_string();
        assert!(err.contains("(4 of 9 bytes)"), "{err}");
        // A header that gives the largest length there is.
        let err = parse_body(&[0xff; 32]).unwrap_err().to_string();
        assert!(
            err.contains("shorter than the data length it states"),
            "{err}"
        );
    }

    #[test]
    fn tags_bind_format_and_offset() {
        let k = [7u8; 32];
        let t = tag(&k, Format::Unordered, 5, b"ciphertext");
        assert_ne!(t, tag(&k, Format::Sequential, 5, b"ciphertext"));
        assert_ne!(t, tag(&k, Format::Unordered, 6, b"ciphertext"));
        assert_ne!(t, tag(&k, Format::Unordered, 5, b"ciphertexu"));
        assert_ne!(t, tag(&k, Format::Unordered, 5, b"ciphertext\0"));
        // The header layout: format, offset in cells.
        let mut input = vec![1];
        input.extend_from_slice(&5u32.to_le_bytes());
        assert_eq!(input.len(), 5);
        input.extend_from_slice(b"ciphertext");
        assert_eq!(t, mac::poly1305(&k, &input));
        input[0] = 2;
        assert_eq!(
            tag(&k, Format::Sequential, 5, b"ciphertext"),
            mac::poly1305(&k, &input)
        );
    }

    #[test]
    fn sealed_messages_come_apart_as_they_were_put_together() {
        let k = [7u8; 32];
        let ciphertext = b"some ciphertext";
        let span = Span::new(2, ciphertext.len() as u64).unwrap();
        assert_eq!(span.offset(), 2048);

        // Unordered: offset, ciphertext, tag. The offset is in cells: 2, for
        // byte 2048.
        let message = seal(Format::Unordered, Form::Binary, span, ciphertext, &k);
        let expected_tag = tag(&k, Format::Unordered, 2, ciphertext);
        assert_eq!(
            message,
            [&2u32.to_le_bytes()[..], ciphertext, &expected_tag].concat()
        );
        let placed = unordered(&message).unwrap();
        assert_eq!(placed.span(), span);
        assert_eq!(placed.ciphertext(), ciphertext);
        assert!(placed.is_authentic(&k));
        assert!(!placed.is_authentic(&[8u8; 32]));
        // Not authentic as a sequential message at the same offset.
        assert!(!sequential(&message[4..], 2).unwrap().is_authentic(&k));

        // Sequential: ciphertext, tag.
        let message = seal(Format::Sequential, Form::Binary, span, ciphertext, &k);
        let expected_tag = tag(&k, Format::Sequential, 2, ciphertext);
        assert_eq!(message, [&ciphertext[..], &expected_tag].concat());
        let placed = sequential(&message, 2).unwrap();
        assert_eq!(placed.span(), span);
        assert_eq!(placed.ciphertext(), ciphertext);
        assert!(placed.is_authentic(&k));
        assert!(!sequential(&message, 1).unwrap().is_authentic(&k));
        assert!(!sequential(&message, 3).unwrap().is_authentic(&k));
    }

    #[test]
    fn a_message_as_text_starts_with_its_format() {
        assert_eq!(Format::Unordered.code(), 1);
        assert_eq!(Format::Sequential.code(), 2);
        let k = [7u8; 32];
        // With its code, either message is a multiple of 3 bytes.
        for (format, ciphertext) in [
            (Format::Unordered, &b"some ciphertext"[..]),
            (Format::Sequential, b"some ciphertext!"),
        ] {
            let span = Span::new(2, ciphertext.len() as u64).unwrap();
            let sealed = seal(format, Form::Binary, span, ciphertext, &k);
            let written = seal(format, text(3), span, ciphertext, &k);
            assert_eq!(written, [&[format.code()][..], &sealed].concat());
            assert_eq!(
                text(3)
                    .written_len(format, ciphertext.len() as u64)
                    .unwrap(),
                written.len() as u64
            );
            assert_eq!(Format::stated_in(&written).unwrap(), (format, &sealed[..]));

            // With the other code, it is parsed as the other format, and
            // isn't authentic: the tag covers the format.
            let other = FORMATS.into_iter().find(|&f| f != format).unwrap();
            let mut relabelled = written.clone();
            relabelled[0] = other.code();
            let (stated, rest) = Format::stated_in(&relabelled).unwrap();
            assert_eq!((stated, rest), (other, &sealed[..]));
            let placed = match stated {
                Format::Unordered => unordered(rest),
                Format::Sequential => sequential(rest, 2),
            };
            assert!(!placed.unwrap().is_authentic(&k), "{format:?}");
        }

        for code in [0, 3, b'1', 0x80, 0xFF] {
            let err = Format::stated_in(&[code, 0, 0]).unwrap_err().to_string();
            let said = format!("its first byte is {code}, not 1 (unordered) or 2 (sequential)");
            assert!(err.contains(&said), "{err}");
        }
        let err = Format::stated_in(&[]).unwrap_err().to_string();
        assert!(err.contains("the block is empty"), "{err}");
        // `stated_in` doesn't check what follows the code.
        assert_eq!(
            Format::stated_in(&[2]).unwrap(),
            (Format::Sequential, &[][..])
        );
    }

    #[test]
    #[should_panic(expected = "the body wasn't built for what the message is written as")]
    fn a_message_as_text_is_of_a_length_that_its_block_takes() {
        let span = Span::new(0, 15).unwrap();
        seal(Format::Sequential, text(10), span, &[0; 15], &[7; 32]);
    }

    #[test]
    fn a_message_is_authentic_in_one_place_wherever_it_is_tried() {
        let k = [7u8; 32];
        let ciphertext = b"some ciphertext";
        let span = Span::new(2, ciphertext.len() as u64).unwrap();
        for format in [Format::Unordered, Format::Sequential] {
            let mut message = seal(format, Form::Binary, span, ciphertext, &k);
            if format == Format::Unordered {
                // The offset that it states has no say in where it is
                // authentic.
                message[..4].copy_from_slice(&7u32.to_le_bytes());
            }
            let (unplaced, stated) = match format {
                Format::Unordered => Unplaced::unordered(&message).unwrap(),
                Format::Sequential => (Unplaced::sequential(&message).unwrap(), 0),
            };
            if format == Format::Unordered {
                assert_eq!(stated, 7);
            }
            for cell in 0..10u32 {
                let placed = unplaced.at(cell).unwrap();
                assert_eq!(placed.span().cell(), cell);
                assert_eq!(placed.span().offset(), u64::from(cell) * 1024);
                assert_eq!(placed.span().pad_len(), span.pad_len());
                assert_eq!(placed.ciphertext(), ciphertext);
                assert_eq!(
                    placed.is_authentic(&k),
                    cell == 2,
                    "{format:?}, cell {cell}"
                );
            }
            // The last cell of the largest key is `u32::MAX - 1`.
            assert!(unplaced.at(u32::MAX).is_err());
            assert!(unplaced.at(u32::MAX - 1).is_ok());
        }
    }

    #[test]
    fn sealed_messages_are_checked_before_they_are_used() {
        for len in [0, 3] {
            let err = unordered(&vec![0; len]).unwrap_err().to_string();
            assert!(err.contains("too short to have an offset"), "{err}");
        }
        for len in [4, 4 + 15] {
            let err = unordered(&vec![0; len]).unwrap_err().to_string();
            assert!(err.contains("too short to have a tag"), "{err}");
        }
        assert!(sequential(&[0; 15], 0).is_err());
        assert_eq!(unordered(&[0; 4 + 16]).unwrap().ciphertext(), b"");
        assert_eq!(sequential(&[0; 16], 0).unwrap().ciphertext(), b"");

        // Cell `u32::MAX` starts where the largest key ends.
        let message = [&u32::MAX.to_le_bytes()[..], &[0; 40]].concat();
        let err = unordered(&message).unwrap_err().to_string();
        assert!(err.contains("beyond the largest possible key"), "{err}");
    }
}
