use super::*;
use std::fs::OpenOptions;
use std::io::Cursor;
use std::ops::Range;
use std::sync::atomic::{AtomicU32, Ordering};

const FORMATS: [Format; 2] = [Format::Unordered, Format::Sequential];

/// Data of this length makes an unpadded message of two whole batches of
/// cells and part of a third.
const LONG: usize = 2 * BATCH * CELL_BODY + 70_000;

/// The number of cells in an unpadded message of [`LONG`] bytes of data.
const LONG_CELLS: usize = 2 * BATCH + 71;

/// Deterministic pad that differs in every cell. The known answers depend on
/// these exact bytes.
fn pad_bytes(cells: usize) -> Vec<u8> {
    (0..cells * CELL_LEN)
        .map(|i| ((i * i * 31 + i * 7 + 13) % 251) as u8)
        .collect()
}

fn temp_file_with(bytes: &[u8], options: &OpenOptions) -> File {
    static FILES: AtomicU32 = AtomicU32::new(0);
    let number = FILES.fetch_add(1, Ordering::Relaxed);
    let name = format!("paddy_core-{}-{number}", std::process::id());
    let path = std::env::temp_dir().join(name);
    std::fs::write(&path, bytes).unwrap();
    let file = options.open(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    file
}

fn temp_file(bytes: &[u8], writable: bool) -> File {
    temp_file_with(bytes, OpenOptions::new().read(true).write(writable))
}

fn pad_of(bytes: &[u8], offset: u32) -> Pad {
    Pad {
        file: temp_file(bytes, true),
        offset,
    }
}

/// A pad of `cells` cells and a partial one.
fn pad(cells: usize, offset: u32) -> Pad {
    let mut bytes = pad_bytes(cells + 1);
    bytes.truncate(cells * CELL_LEN + 100);
    pad_of(&bytes, offset)
}

fn contents(mut file: &File) -> Vec<u8> {
    let mut bytes = Vec::new();
    file.rewind().unwrap();
    file.read_to_end(&mut bytes).unwrap();
    bytes
}

fn overwrite(pad: &Pad, at: usize, bytes: &[u8]) {
    let mut file = &pad.file;
    file.seek(SeekFrom::Start(at as u64)).unwrap();
    file.write_all(bytes).unwrap();
}

/// Zeroes only the MAC bytes of `cells`, as an erasure that was interrupted
/// after its first step leaves them.
fn lose_mac_bytes(pad: &Pad, cells: &[usize]) {
    for cell in cells {
        overwrite(pad, cell * CELL_LEN, &[0; MAC_KEY_LEN]);
    }
}

/// [`LONG`] bytes of data that differ from cell to cell.
fn longest_data() -> Vec<u8> {
    (0..LONG).map(|i| (i % 251) as u8).collect()
}

/// The data of the longer known answers.
fn long_data() -> Vec<u8> {
    (0..1000).map(|i| (i * 7 + i / 3) as u8).collect()
}

fn block(len: u64) -> Padding {
    Padding::Block(NonZeroU64::new(len).unwrap())
}

/// The tag of `covered` in one piece, to check [`Tagger`] against.
fn tag(mac_key: &[u8; MAC_KEY_LEN], covered: &[u8]) -> [u8; TAG_LEN] {
    Poly1305::new(mac_key.into())
        .compute_unpadded(covered)
        .into()
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// Returns the result with whatever was written, even on failure.
fn try_encrypt(
    pad: &mut Pad,
    data: &[u8],
    format: Format,
    padding: Padding,
) -> (Result<(), Error>, Vec<u8>) {
    let mut message = Vec::new();
    let result = pad.encrypt(Cursor::new(data), &mut message, format, padding);
    (result, message)
}

/// Returns the result with whatever was written, even on failure.
fn try_decrypt(
    pad: &mut Pad,
    cell: Option<u32>,
    message: &[u8],
    format: Format,
) -> (Result<(), Error>, Vec<u8>) {
    let mut data = Vec::new();
    let result = pad.decrypt(cell, Cursor::new(message), &mut data, format);
    (result, data)
}

fn encrypt(pad: &mut Pad, data: &[u8], format: Format, padding: Padding) -> Result<Vec<u8>, Error> {
    let (result, message) = try_encrypt(pad, data, format, padding);
    result.map(|()| message)
}

fn decrypt(pad: &mut Pad, message: &[u8], format: Format) -> Result<Vec<u8>, Error> {
    let (result, data) = try_decrypt(pad, None, message, format);
    result.map(|()| data)
}

fn bytes_of(cells: Range<usize>) -> Range<usize> {
    cells.start * CELL_LEN..cells.end * CELL_LEN
}

/// A fresh pad of `len` bytes with `cells` zeroed.
fn erased_in(len: usize, cells: Range<usize>) -> Vec<u8> {
    let mut bytes = pad_bytes(len.div_ceil(CELL_LEN));
    bytes.truncate(len);
    bytes[bytes_of(cells)].fill(0);
    bytes
}

/// Asserts that exactly `cells` of the pad are erased and the rest is
/// untouched.
#[track_caller]
fn assert_erased(pad: &Pad, cells: Range<usize>) {
    let now = contents(&pad.file);
    let expected = erased_in(now.len(), cells);
    assert!(now == expected, "the pad isn't erased where it should be");
}

/// The number of cells that a message of `len` bytes uses.
fn cells_of(len: usize, format: Format) -> usize {
    (len - format.offset_len() - TAG_LEN).div_ceil(CELL_BODY)
}

/// Known answers from the implementation that this crate replaced, to show
/// that the wire format hasn't changed.
#[test]
fn messages_are_what_they_always_were() {
    let long = long_data();
    for (format, cell, padding, data, message) in [
        (
            Format::Unordered,
            0,
            Padding::Padme,
            &b"hello bob"[..],
            "000000006176c251764c1e95aceb74f50366a92feef035b37473b030e9e5249c57508701b4aade550af82\
             e9d4f3f6dd9f9124df30f0799b7b320f229682bd844",
        ),
        (
            Format::Sequential,
            1,
            Padding::Padme,
            b"",
            "7473b030e9e5249c57508701b4aade550af82e9d4f3f6dd98875a00eb59fc732d6bde24aebcff156f4d5f\
             456f1cfeb4a0df69eb2bd959178880557cd75a04fa0",
        ),
        (
            Format::Sequential,
            5,
            block(100),
            b"abc",
            "b37374b354928d2fa966619a16cbc3f972291e51c27668980bb7a6d343ecd8076f1a032a8f371d41a3482\
             b4cab4d2d4ba746233e97330d257b14e60053e4b8ca1fad7e8dda6a38448e1be1ea36bb8389cd54191c0e\
             a7629d319dad67e7fa83605058019c",
        ),
    ] {
        let message = hex(message);
        let mut sender = pad(8, cell);
        let sent = encrypt(&mut sender, data, format, padding).unwrap();
        assert_eq!(sent, message, "{format:?} at cell {cell}");
        let mut receiver = pad(8, cell);
        assert_eq!(decrypt(&mut receiver, &message, format).unwrap(), data);
    }

    // Two cells each. Only the tags are pinned: the next test checks how a
    // body is encrypted.
    for (format, cell, padding, len, tag) in [
        (
            Format::Unordered,
            2,
            block(1),
            1024,
            "10752e0fe18bb7d9e30eff3051c41eb4",
        ),
        (
            Format::Sequential,
            4,
            Padding::Padme,
            1024,
            "3c67d8cb3e389070ec5d110e4bdfaed4",
        ),
    ] {
        let mut sender = pad(8, cell);
        let sent = encrypt(&mut sender, &long, format, padding).unwrap();
        assert_eq!(sent.len(), len, "{format:?}");
        assert_eq!(sent[len - TAG_LEN..], hex(tag), "{format:?}");
        assert_eq!(sender.offset, cell + 2);
        let mut receiver = pad(8, cell);
        assert_eq!(decrypt(&mut receiver, &sent, format).unwrap(), long);
    }
}

#[test]
fn a_message_is_laid_out_as_documented() {
    let key = pad_bytes(8);
    // A 2024-byte message, padded to 2048. Its 2028-byte body (all but the
    // offset and the tag) spans three cells.
    let data: Vec<u8> = (0..2000u32).map(|i| (i % 251) as u8).collect();
    let mut sender = pad(8, 3);
    let message = encrypt(&mut sender, &data, Format::Unordered, Padding::Padme).unwrap();
    assert_eq!(message.len(), 2048);
    assert_eq!(sender.offset, 6);
    assert_eq!(message[..4], 3u32.to_le_bytes());

    // The body is XORed with each cell's 992 encryption bytes, skipping its
    // 32 MAC bytes. The padding is zeros.
    let mut plain = 2000u32.to_le_bytes().to_vec();
    plain.extend_from_slice(&data);
    plain.resize(2048 - 4 - 16, 0);
    let body = &message[4..message.len() - TAG_LEN];
    assert_eq!(body.len(), plain.len());
    for (i, (c, p)) in body.iter().zip(&plain).enumerate() {
        let at = 3 * CELL_LEN + i / 992 * CELL_LEN + 32 + i % 992;
        assert_eq!(c ^ p, key[at], "body byte {i}");
    }

    // The tag covers the format's code, the offset, and the body, under the
    // first cell's MAC bytes.
    let mac_key: [u8; 32] = key[3 * CELL_LEN..][..32].try_into().unwrap();
    let mut covered = vec![1];
    covered.extend_from_slice(&3u32.to_le_bytes());
    covered.extend_from_slice(body);
    assert_eq!(message[message.len() - TAG_LEN..], tag(&mac_key, &covered));

    // A sequential message is the same without its offset, under code 2.
    let mut sender = pad(8, 3);
    let sequential = encrypt(&mut sender, &data, Format::Sequential, block(2044)).unwrap();
    assert_eq!(sequential.len(), 2044);
    assert_eq!(sequential[..body.len()], *body);
    covered[0] = 2;
    assert_eq!(sequential[body.len()..], tag(&mac_key, &covered));
    assert_ne!(sequential[body.len()..], message[message.len() - TAG_LEN..]);
}

#[test]
fn a_long_message_takes_its_cells_in_order() {
    let key = pad_bytes(LONG_CELLS + 10);
    let data = longest_data();
    let mut sender = pad(LONG_CELLS + 10, 2);
    let message = encrypt(&mut sender, &data, Format::Sequential, block(1)).unwrap();
    let body = &message[..message.len() - TAG_LEN];
    let plain = [&(LONG as u32).to_le_bytes()[..], &data].concat();
    assert_eq!(body.len(), plain.len());
    let cells = body.len().div_ceil(992);
    assert_eq!(cells, LONG_CELLS);
    assert_eq!(sender.offset as usize, 2 + cells);
    assert_erased(&sender, 2..2 + cells);
    for (i, (c, p)) in body.iter().zip(&plain).enumerate() {
        let at = (2 + i / 992) * CELL_LEN + 32 + i % 992;
        assert_eq!(c ^ p, key[at], "body byte {i}");
    }

    let mut receiver = pad(LONG_CELLS + 10, 2);
    let out = decrypt(&mut receiver, &message, Format::Sequential).unwrap();
    assert!(out == data, "the data came back wrong");
    assert_erased(&receiver, 2..2 + cells);
}

/// Messages that end just before, exactly at, and just after the end of a
/// batch.
#[test]
fn messages_come_back_whose_cells_fill_their_batches() {
    // The data that exactly fills one batch of cells, in an unpadded
    // sequential message with its 4-byte length.
    let full = BATCH * CELL_BODY - 4;
    let sizes = [full - 1, full, full + 1, full + BATCH * CELL_BODY];
    let cells = [BATCH, BATCH, BATCH + 1, 2 * BATCH];
    let total: usize = cells.iter().sum();
    let (mut sender, mut receiver) = (pad(total + 1, 0), pad(total + 1, 0));
    let mut used = 0;
    for (size, cells) in sizes.into_iter().zip(cells) {
        let data: Vec<u8> = (0..size).map(|i| (i * 31 % 251) as u8).collect();
        let message = encrypt(&mut sender, &data, Format::Sequential, block(1)).unwrap();
        assert_eq!(message.len(), 4 + size + TAG_LEN);
        used += cells;
        assert_eq!(sender.offset as usize, used, "{size} bytes");

        let out = decrypt(&mut receiver, &message, Format::Sequential).unwrap();
        assert!(out == data, "{size} bytes came back wrong");
        assert_eq!(receiver.offset as usize, used, "{size} bytes");
    }
    assert_erased(&sender, 0..total);
    assert_erased(&receiver, 0..total);
}

#[test]
fn an_erased_cell_is_found_in_any_batch() {
    // The second cell of the second batch of a message at cell 3.
    let gone = 3 + BATCH + 1;
    let data = vec![3u8; (BATCH + 50) * CELL_BODY];
    let cells = BATCH + 51;

    // A sender finds it before it erases anything.
    let mut sender = pad(cells + 5, 3);
    lose_mac_bytes(&sender, &[gone]);
    let error = unsent(&mut sender, &data, Format::Unordered, block(1));
    assert!(
        matches!(error, Error::Erased { cell } if cell as usize == gone),
        "{error}"
    );

    // A receiver finds it once the message is authentic, and no sooner.
    let message = encrypt(&mut pad(cells + 5, 3), &data, Format::Unordered, block(1)).unwrap();
    let mut forged = message.clone();
    *forged.last_mut().unwrap() ^= 1;
    let mut receiver = pad(cells + 5, 0);
    lose_mac_bytes(&receiver, &[gone]);
    let error = refused(&mut receiver, &forged, Format::Unordered);
    assert!(matches!(error, Error::NotAuthentic), "{error}");
    let error = undecrypted(&mut receiver, &message, Format::Unordered);
    assert!(
        matches!(error, Error::AlreadyDecrypted { cell } if cell as usize == gone),
        "{error}"
    );
    assert_eq!(receiver.offset as usize, 3 + cells);
    assert_erased(&receiver, 3..3 + cells);
}

/// The test vector of RFC 8439 section 2.5.2: plain Poly1305, with no length
/// block and a final block that isn't zero-padded.
#[test]
fn the_tag_is_poly1305() {
    let mac_key: [u8; 32] = hex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
        .try_into()
        .unwrap();
    let t = tag(&mac_key, b"Cryptographic Forum Research Group");
    assert_eq!(t.to_vec(), hex("a8061dc1305136c6c22b8baf0c0127a9"));
}

#[test]
fn a_tag_is_the_same_however_its_bytes_arrive() {
    let mac_key: [u8; 32] = pad_bytes(1)[..32].try_into().unwrap();
    let body: Vec<u8> = (0..3000u32).map(|i| (i * 7 % 251) as u8).collect();
    for (format, code) in [(Format::Unordered, 1), (Format::Sequential, 2)] {
        // What the tag of a message at cell 9 covers.
        let covered = |body: &[u8]| [&[code][..], &9u32.to_le_bytes(), body].concat();
        for len in (0..70).chain([991, 992, 993, 3000]) {
            let body = &body[..len];
            let whole = tag(&mac_key, &covered(body));
            for step in [1, 3, 11, 15, 16, 17, 32, 992, 3000] {
                let mut tagger = Tagger::new(&mac_key, format, 9);
                for part in body.chunks(step) {
                    tagger.update(part);
                }
                assert_eq!(tagger.finish(), whole, "{len} bytes, {step} at a time");
            }
        }
    }
}

#[test]
fn messages_of_every_size_come_back() {
    let sizes = [0, 1, 40, 41, 936, 937, 988, 989, 1960, 1961, 5000, 70_000];
    for format in FORMATS {
        for padding in [Padding::Padme, block(1), block(7), block(4096)] {
            let (mut sender, mut receiver) = (pad(400, 0), pad(400, 0));
            let mut used = 0;
            for size in sizes {
                let data: Vec<u8> = (0..size).map(|i| (i * 31 % 251) as u8).collect();
                let message = encrypt(&mut sender, &data, format, padding).unwrap();
                let said = format.message_len(size as u64, padding).unwrap();
                assert_eq!(message.len() as u64, said, "{format:?}, {size} bytes");
                used += cells_of(message.len(), format);
                assert_eq!(sender.offset as usize, used);
                assert_erased(&sender, 0..used);

                let out = decrypt(&mut receiver, &message, format).unwrap();
                assert_eq!(out, data, "{format:?}, {padding:?}, {size} bytes");
                assert_eq!(receiver.offset as usize, used);
                assert_erased(&receiver, 0..used);
            }
        }
    }
}

#[test]
fn only_what_is_left_of_the_input_is_used() {
    let mut sender = pad(4, 0);
    let mut input = Cursor::new(b"skipped, sent".to_vec());
    input.set_position(9);
    let mut message = Vec::new();
    sender
        .encrypt(&mut input, &mut message, Format::Unordered, Padding::Padme)
        .unwrap();

    let mut input = Cursor::new([b"junk", &message[..]].concat());
    input.set_position(4);
    let mut data = Vec::new();
    pad(4, 0)
        .decrypt(None, &mut input, &mut data, Format::Unordered)
        .unwrap();
    assert_eq!(data, b"sent");
}

#[test]
fn a_stream_can_be_a_value_or_a_trait_object() {
    let mut message = Vec::new();
    let output: &mut dyn Write = &mut message;
    pad(4, 0)
        .encrypt(
            Cursor::new(b"sent"),
            output,
            Format::Unordered,
            Padding::Padme,
        )
        .unwrap();

    let mut data = Vec::new();
    let output: &mut dyn Write = &mut data;
    pad(4, 0)
        .decrypt(None, Cursor::new(&message), output, Format::Unordered)
        .unwrap();
    assert_eq!(data, b"sent");
}

#[test]
fn unordered_messages_are_decrypted_in_any_order() {
    let (mut sender, mut receiver) = (pad(8, 0), pad(8, 0));
    let send = |sender: &mut Pad, data: &[u8], format| {
        encrypt(sender, data, format, Padding::Padme).unwrap()
    };
    let a = send(&mut sender, b"a", Format::Unordered);
    // Two cells.
    let b = send(&mut sender, &[2; 1000], Format::Unordered);
    let c = send(&mut sender, b"c", Format::Sequential);
    let d = send(&mut sender, b"d", Format::Sequential);
    assert_eq!(sender.offset, 5);

    assert_eq!(
        decrypt(&mut receiver, &b, Format::Unordered).unwrap(),
        [2; 1000]
    );
    assert_eq!(receiver.offset, 3);
    assert_erased(&receiver, 1..3);
    // Sequential messages carry on from there.
    assert_eq!(
        decrypt(&mut receiver, &c, Format::Sequential).unwrap(),
        b"c"
    );
    assert_eq!(receiver.offset, 4);
    // A late message doesn't move the offset back.
    assert_eq!(decrypt(&mut receiver, &a, Format::Unordered).unwrap(), b"a");
    assert_eq!(receiver.offset, 4);
    assert_eq!(
        decrypt(&mut receiver, &d, Format::Sequential).unwrap(),
        b"d"
    );
    assert_eq!(receiver.offset, 5);
    assert_erased(&receiver, 0..5);
}

#[test]
fn a_sequential_message_is_authentic_only_in_its_turn() {
    let (mut sender, mut receiver) = (pad(8, 0), pad(8, 0));
    let first = encrypt(&mut sender, b"first", Format::Sequential, Padding::Padme).unwrap();
    let second = encrypt(&mut sender, b"second", Format::Sequential, Padding::Padme).unwrap();

    let refused = decrypt(&mut receiver, &second, Format::Sequential);
    assert!(matches!(refused, Err(Error::NotAuthentic)));
    assert_eq!(receiver.offset, 0);
    assert_erased(&receiver, 0..0);

    assert_eq!(
        decrypt(&mut receiver, &first, Format::Sequential).unwrap(),
        b"first"
    );
    assert_eq!(
        decrypt(&mut receiver, &second, Format::Sequential).unwrap(),
        b"second"
    );

    // Setting the offset decrypts a message out of its turn.
    let mut receiver = pad(8, 1);
    assert_eq!(
        decrypt(&mut receiver, &second, Format::Sequential).unwrap(),
        b"second"
    );
    assert_eq!(receiver.offset, 2);
    assert_erased(&receiver, 1..2);
}

/// A message is authentic only at the cell where it was encrypted, whatever
/// offset it states or its receiver expects.
#[test]
fn a_message_is_decrypted_at_the_cell_that_is_given() {
    for format in FORMATS {
        // Cells 3 to 5, though an unordered one says that it is at cell 4.
        let mut message = encrypt(&mut pad(8, 3), &[9; 2000], format, Padding::Padme).unwrap();
        if format == Format::Unordered {
            message[..4].copy_from_slice(&4u32.to_le_bytes());
        }
        // The offset stays where it was while other cells are tried.
        let mut receiver = pad(8, 1);
        let at = |receiver: &mut Pad, cell| {
            let (result, data) = try_decrypt(receiver, Some(cell), &message, format);
            result.map(|()| data)
        };
        for cell in [0, 1, 2, 4, 7] {
            let before = contents(&receiver.file);
            let result = at(&mut receiver, cell);
            assert!(
                matches!(result, Err(Error::NotAuthentic | Error::NoRoom { .. })),
                "{format:?} at cell {cell}"
            );
            assert_eq!(receiver.offset, 1);
            assert!(contents(&receiver.file) == before, "the pad was changed");
        }
        assert_eq!(at(&mut receiver, 3).unwrap(), [9; 2000]);
        assert_eq!(receiver.offset, 6);
        assert_erased(&receiver, 3..6);

        // With no cell given, it is tried at the stated or expected offset.
        let mut receiver = pad(8, 3);
        let (result, data) = try_decrypt(&mut receiver, None, &message, format);
        match format {
            Format::Unordered => assert!(matches!(result, Err(Error::NotAuthentic))),
            Format::Sequential => assert_eq!(data, [9; 2000]),
        }
    }

    // A late message leaves the offset where it is.
    let message = encrypt(&mut pad(8, 1), b"late", Format::Sequential, Padding::Padme).unwrap();
    let mut receiver = pad(8, 6);
    let (result, data) = try_decrypt(&mut receiver, Some(1), &message, Format::Sequential);
    result.unwrap();
    assert_eq!(data, b"late");
    assert_eq!(receiver.offset, 6);
    assert_erased(&receiver, 1..2);
}

/// Asserts that `message` isn't decrypted, with nothing written, and
/// returns the error.
#[track_caller]
fn undecrypted(receiver: &mut Pad, message: &[u8], format: Format) -> Error {
    let (result, data) = try_decrypt(receiver, None, message, format);
    let error = result.expect_err("the message was decrypted");
    assert!(
        data.is_empty(),
        "a message that wasn't decrypted produced output"
    );
    error
}

/// Asserts that `message` is refused with nothing written, erased or moved,
/// and returns the error.
#[track_caller]
fn refused(receiver: &mut Pad, message: &[u8], format: Format) -> Error {
    let offset = receiver.offset;
    let before = contents(&receiver.file);
    let error = undecrypted(receiver, message, format);
    assert_eq!(receiver.offset, offset);
    assert!(contents(&receiver.file) == before, "the pad was changed");
    error
}

#[test]
fn a_message_that_was_changed_is_refused() {
    for format in FORMATS {
        let mut sender = pad(4, 1);
        let message = encrypt(&mut sender, b"pay 100 to carol", format, Padding::Padme).unwrap();
        let mut receiver = pad(4, 1);

        // A bit flipped in the offset points at another cell, or past the
        // pad (`NoRoom`).
        for i in 0..message.len() {
            let mut forged = message.clone();
            forged[i] ^= 0x01;
            let error = refused(&mut receiver, &forged, format);
            assert!(
                matches!(error, Error::NotAuthentic | Error::NoRoom { .. }),
                "{format:?}, byte {i}: {error}"
            );
        }
        for len in [message.len() - 1, message.len() - 16, 30] {
            let error = refused(&mut receiver, &message[..len], format);
            assert!(matches!(error, Error::NotAuthentic), "{len} bytes: {error}");
        }
        let extended = [&message[..], &[0]].concat();
        let error = refused(&mut receiver, &extended, format);
        assert!(matches!(error, Error::NotAuthentic), "{error}");

        // The same bytes in the other format: the tag covers the code.
        let other = match format {
            Format::Unordered => (&message[4..], Format::Sequential),
            Format::Sequential => (
                &[&1u32.to_le_bytes()[..], &message].concat()[..],
                Format::Unordered,
            ),
        };
        let error = refused(&mut receiver, other.0, other.1);
        assert!(matches!(error, Error::NotAuthentic), "{format:?}: {error}");

        let mut stranger = pad_of(&[0xA5; 4 * CELL_LEN], 1);
        let error = refused(&mut stranger, &message, format);
        assert!(matches!(error, Error::NotAuthentic), "{format:?}: {error}");

        assert_eq!(
            decrypt(&mut receiver, &message, format).unwrap(),
            b"pay 100 to carol"
        );
    }
}

#[test]
fn a_message_is_too_short_without_its_fixed_parts() {
    for (format, min) in [(Format::Unordered, 24), (Format::Sequential, 20)] {
        let mut receiver = pad(4, 0);
        for len in [0, 3, 16, min - 1] {
            let error = refused(&mut receiver, &vec![0; len], format);
            assert!(
                matches!(error, Error::TooShort { len: l, min: m } if l == len as u64 && m == min as u64),
                "{format:?}, {len} bytes: {error}"
            );
        }
        let mut sender = pad(4, 0);
        let empty = encrypt(&mut sender, b"", format, block(1)).unwrap();
        assert_eq!(empty.len(), min);
        assert_eq!(decrypt(&mut receiver, &empty, format).unwrap(), b"");
    }
}

#[test]
fn a_message_is_decrypted_once() {
    for format in FORMATS {
        let mut sender = pad(8, 2);
        // Three cells.
        let message = encrypt(&mut sender, &[9; 2000], format, Padding::Padme).unwrap();
        let mut receiver = pad(8, 2);
        assert_eq!(decrypt(&mut receiver, &message, format).unwrap(), [9; 2000]);
        assert_erased(&receiver, 2..5);

        // With the MAC key gone, a second copy can't be told from a forgery.
        // Erased pad is an all-zero MAC key, under which a zero tag is right
        // for anything, so it has to be refused, not verified.
        receiver.offset = 2;
        let error = refused(&mut receiver, &message, format);
        assert!(matches!(error, Error::Erased { cell: 2 }), "{error}");
        let mut forged = match format {
            Format::Unordered => 2u32.to_le_bytes().to_vec(),
            Format::Sequential => Vec::new(),
        };
        forged.extend_from_slice(&[0; 4 + 16]);
        let error = refused(&mut receiver, &forged, format);
        assert!(matches!(error, Error::Erased { cell: 2 }), "{error}");

        // Nor can the sender's copy decrypt it.
        sender.offset = 2;
        let error = refused(&mut sender, &message, format);
        assert!(matches!(error, Error::Erased { cell: 2 }), "{error}");
    }
}

/// Asserts that `data` isn't encrypted, with nothing written, erased or
/// moved, and returns the error.
#[track_caller]
fn unsent(sender: &mut Pad, data: &[u8], format: Format, padding: Padding) -> Error {
    let offset = sender.offset;
    let before = contents(&sender.file);
    let (result, message) = try_encrypt(sender, data, format, padding);
    let error = result.expect_err("the data was encrypted");
    assert!(message.is_empty(), "a failed encryption produced output");
    assert_eq!(sender.offset, offset);
    assert!(contents(&sender.file) == before, "the pad was changed");
    error
}

#[test]
fn erased_pad_is_never_used() {
    let mut sender = pad(8, 0);
    encrypt(&mut sender, &[7; 1000], Format::Sequential, Padding::Padme).unwrap();
    assert_erased(&sender, 0..2);
    for cell in [0, 1] {
        sender.offset = cell;
        let error = unsent(&mut sender, b"x", Format::Unordered, Padding::Padme);
        assert!(
            matches!(error, Error::Erased { cell: c } if c == cell),
            "{error}"
        );
    }

    // A message that starts in unused pad and runs into a cell that has lost
    // only its MAC bytes.
    let mut sender = pad(8, 3);
    lose_mac_bytes(&sender, &[4]);
    let error = unsent(&mut sender, &[1; 1000], Format::Unordered, Padding::Padme);
    assert!(matches!(error, Error::Erased { cell: 4 }), "{error}");
    // One nonzero MAC byte means not erased, and zeros among the encryption
    // bytes don't count.
    overwrite(&sender, 4 * CELL_LEN + MAC_KEY_LEN - 1, &[1]);
    overwrite(&sender, 4 * CELL_LEN + MAC_KEY_LEN, &[0; 64]);
    encrypt(&mut sender, &[1; 1000], Format::Unordered, Padding::Padme).unwrap();
    assert_eq!(sender.offset, 5);

    // An authentic message with a later cell erased isn't decrypted with
    // zeros.
    let mut sender = pad(8, 3);
    let message = encrypt(&mut sender, &[9; 2000], Format::Unordered, Padding::Padme).unwrap();
    let mut receiver = pad(8, 0);
    lose_mac_bytes(&receiver, &[5]);
    let error = undecrypted(&mut receiver, &message, Format::Unordered);
    assert!(
        matches!(error, Error::AlreadyDecrypted { cell: 5 }),
        "{error}"
    );
}

/// Cells that an interrupted erasure left partly erased are never used, but
/// still hold pad that decrypts a sent message. They are fully erased when a
/// message that needs them is refused.
#[test]
fn an_interrupted_erasure_is_finished() {
    for format in FORMATS {
        // Cells 3 to 5.
        let message = encrypt(&mut pad(8, 3), &[9; 2000], format, Padding::Padme).unwrap();
        let mut forged = message.clone();
        *forged.last_mut().unwrap() ^= 1;

        // Interrupted after its first step: every cell has lost only its MAC
        // bytes. Without its MAC key the message is no better than the
        // forgery, and either one has the rest of those cells erased.
        for message in [&message, &forged] {
            let mut receiver = pad(8, 3);
            lose_mac_bytes(&receiver, &[3, 4, 5]);
            let error = undecrypted(&mut receiver, message, format);
            assert!(matches!(error, Error::Erased { cell: 3 }), "{error}");
            assert_eq!(receiver.offset, 3);
            assert_erased(&receiver, 3..6);
            // Nothing is left to finish.
            let error = refused(&mut receiver, message, format);
            assert!(matches!(error, Error::Erased { cell: 3 }), "{error}");
        }

        // Only cells that are erased already are finished, and only where
        // the message would be. Cell 4 still has its MAC bytes, and cell 6
        // is past the message.
        let mut receiver = pad(8, 3);
        lose_mac_bytes(&receiver, &[3, 5, 6]);
        let error = undecrypted(&mut receiver, &forged, format);
        assert!(matches!(error, Error::Erased { cell: 3 }), "{error}");
        assert_eq!(receiver.offset, 3);
        let now = contents(&receiver.file);
        let mut expected = erased_in(now.len(), 3..4);
        expected[bytes_of(5..6)].fill(0);
        expected[6 * CELL_LEN..][..MAC_KEY_LEN].fill(0);
        assert!(now == expected, "the wrong cells were finished");

        // Only a later cell has lost its MAC bytes. A forgery fails against
        // the MAC key and changes nothing. The message is authentic, so its
        // sender has spent its pad: all of it is erased, and the offset
        // moves past it as if it had been decrypted.
        let mut receiver = pad(8, 3);
        lose_mac_bytes(&receiver, &[5]);
        let error = refused(&mut receiver, &forged, format);
        assert!(matches!(error, Error::NotAuthentic), "{error}");
        let error = undecrypted(&mut receiver, &message, format);
        assert!(
            matches!(error, Error::AlreadyDecrypted { cell: 5 }),
            "{error}"
        );
        assert_eq!(receiver.offset, 6);
        assert_erased(&receiver, 3..6);
        receiver.offset = 3;
        let error = refused(&mut receiver, &message, format);
        assert!(matches!(error, Error::Erased { cell: 3 }), "{error}");
    }

    // A late message's pad is finished without moving the offset back.
    let message = encrypt(&mut pad(8, 1), &[9; 1000], Format::Unordered, block(1)).unwrap();
    let mut receiver = pad(8, 7);
    lose_mac_bytes(&receiver, &[2]);
    let error = undecrypted(&mut receiver, &message, Format::Unordered);
    assert!(
        matches!(error, Error::AlreadyDecrypted { cell: 2 }),
        "{error}"
    );
    assert_eq!(receiver.offset, 7);
    assert_erased(&receiver, 1..3);
}

/// A cell is erased if its MAC bytes are gone, whatever else it holds.
/// Asking finishes nothing and moves nothing.
#[test]
fn a_cell_is_asked_whether_it_is_erased_without_changing_it() {
    // Cell 1 has lost only its MAC bytes, and cell 2 everything.
    let mut asked = pad(4, 2);
    lose_mac_bytes(&asked, &[1]);
    overwrite(&asked, 2 * CELL_LEN, &[0; CELL_LEN]);
    let before = contents(&asked.file);
    for (cell, erased) in [(0, false), (1, true), (2, true), (3, false)] {
        assert_eq!(asked.is_erased(cell).unwrap(), erased, "cell {cell}");
    }
    // The partial cell that the pad ends in is none of its cells, nor is any
    // cell past it.
    for cell in [4, 5, u32::MAX] {
        let error = asked.is_erased(cell).unwrap_err();
        assert!(
            matches!(error, Error::NoRoom { cell: at, cells: 1, pad_cells: 4 } if at == cell),
            "cell {cell}: {error}"
        );
    }
    assert!(contents(&asked.file) == before, "the pad was changed");
    assert_eq!(asked.offset, 2);

    // `decrypt` refuses a message at the cells that are said to be erased,
    // and at no others.
    let message = encrypt(&mut pad(4, 1), b"x", Format::Sequential, block(1)).unwrap();
    for cell in 0..4 {
        let erased = asked.is_erased(cell).unwrap();
        let (result, _) = try_decrypt(&mut asked, Some(cell), &message, Format::Sequential);
        let error = result.unwrap_err();
        assert_eq!(matches!(error, Error::Erased { .. }), erased, "{error}");
    }
}

#[test]
fn a_message_needs_whole_cells_that_the_pad_has() {
    // Three cells, and 100 bytes that no message uses.
    let room = |cell: u32, data_len: usize| {
        let mut sender = pad(3, cell);
        let data = vec![1; data_len];
        match encrypt(&mut sender, &data, Format::Sequential, block(1)) {
            Ok(_) => None,
            Err(Error::NoRoom {
                cell: at,
                cells,
                pad_cells,
            }) => {
                assert_eq!((at, pad_cells), (cell, 3));
                assert_eq!(sender.offset, cell);
                assert_erased(&sender, 0..0);
                Some(cells)
            }
            Err(other) => panic!("{other}"),
        }
    };
    // Unpadded, a cell holds 992 bytes: the length and 988 of data.
    assert_eq!(room(0, 0), None);
    assert_eq!(room(0, 988), None);
    assert_eq!(room(2, 988), None);
    assert_eq!(room(2, 989), Some(2));
    assert_eq!(room(0, 3 * 992 - 4), None);
    assert_eq!(room(0, 3 * 992 - 3), Some(4));
    // The partial cell, and cells past the end of the pad.
    assert_eq!(room(3, 0), Some(1));
    assert_eq!(room(4, 0), Some(1));
    assert_eq!(room(u32::MAX, 0), Some(1));
    assert_eq!(room(u32::MAX - 1, 989), Some(2));

    // A stated offset is checked the same way.
    let mut sender = pad(3, 0);
    let mut message = encrypt(&mut sender, b"x", Format::Unordered, Padding::Padme).unwrap();
    for cell in [3, 4, 1000, u32::MAX] {
        message[..4].copy_from_slice(&cell.to_le_bytes());
        let error = refused(&mut pad(3, 0), &message, Format::Unordered);
        assert!(
            matches!(error, Error::NoRoom { cell: at, cells: 1, pad_cells: 3 } if at == cell),
            "cell {cell}: {error}"
        );
    }

    // A message that needs more cells than fit in a `u32`.
    let huge = block(MAX_PAD_LEN);
    let error = unsent(&mut pad(3, 0), b"x", Format::Unordered, huge);
    assert!(matches!(error, Error::NoRoom { cells, .. } if cells > u64::from(u32::MAX)));

    let mut small = pad_of(&[1; CELL_LEN - 1], 0);
    let error = unsent(&mut small, b"", Format::Unordered, Padding::Padme);
    assert!(
        matches!(error, Error::NoRoom { pad_cells: 0, .. }),
        "{error}"
    );

    assert_eq!(usable_cells(0), 0);
    assert_eq!(usable_cells(CELL_LEN as u64 - 1), 0);
    assert_eq!(usable_cells(3 * CELL_LEN as u64 + 100), 3);
    assert_eq!(usable_cells(MAX_PAD_LEN - 1), u32::MAX - 1);
    assert_eq!(usable_cells(MAX_PAD_LEN), u32::MAX);
    assert_eq!(usable_cells(u64::MAX), u32::MAX);
    assert_eq!(start_of(0), 0);
    assert_eq!(start_of(3), 3 * CELL_LEN as u64);
    assert_eq!(start_of(usable_cells(u64::MAX)), MAX_PAD_LEN);
}

#[test]
fn a_message_states_no_more_data_than_it_holds() {
    // An authentic message, as only a faulty sender would make it: its body
    // states `stated` bytes of data and holds 4.
    let forge = |stated: u32| {
        let key = pad_bytes(1);
        let mut covered = vec![2, 0, 0, 0, 0];
        covered.extend_from_slice(&stated.to_le_bytes());
        covered.extend_from_slice(b"data");
        for (byte, pad) in covered[5..].iter_mut().zip(&key[MAC_KEY_LEN..]) {
            *byte ^= pad;
        }
        let mac_key: [u8; 32] = key[..32].try_into().unwrap();
        let tag = tag(&mac_key, &covered);
        [&covered[5..], &tag].concat()
    };
    let mut receiver = pad(2, 0);
    for stated in [5, 1000, u32::MAX] {
        let error = refused(&mut receiver, &forge(stated), Format::Sequential);
        assert!(
            matches!(error, Error::BadLength { stated: s, held: 4 } if s == stated),
            "{error}"
        );
    }
    // Whatever follows the data is ignored.
    assert_eq!(
        decrypt(&mut receiver, &forge(2), Format::Sequential).unwrap(),
        b"da"
    );
}

/// The attack that the cell layout exists to stop. Zero padding XORed with
/// pad is the pad itself, so anyone who sees a message knows the pad under
/// its padding. If a message could start there, those bytes would be its MAC
/// key, and a valid tag could be forged for anything.
#[test]
fn known_pad_cannot_authenticate_a_forgery() {
    let key = pad_bytes(4);
    let mut sender = pad(4, 0);
    // 95 bytes of padding: room for a MAC key and a forgery's pad.
    let message = encrypt(&mut sender, b"hello bob", Format::Unordered, block(128)).unwrap();
    assert_eq!(message.len(), 128);

    // What an eavesdropper learns from the ciphertext alone.
    let body = &message[4..message.len() - TAG_LEN];
    let known = &body[4 + 9..];
    let known_at = MAC_KEY_LEN + 4 + 9;
    assert_eq!(known, &key[known_at..known_at + known.len()]);

    // A forgery that takes its MAC key and its pad from those bytes.
    let (mac_key, enc_pad) = known.split_at(MAC_KEY_LEN);
    let mac_key: [u8; 32] = mac_key.try_into().unwrap();
    let mut forged_body = 4u32.to_le_bytes().to_vec();
    forged_body.extend_from_slice(b"evil");
    for (byte, pad) in forged_body.iter_mut().zip(enc_pad) {
        *byte ^= pad;
    }

    // An offset counts cells, so the nearest a message can name is the cell
    // that those bytes are in, whose MAC key nobody has seen.
    let mut receiver = pad(4, 0);
    for (format, code) in [(Format::Unordered, 1), (Format::Sequential, 2)] {
        let covered = [&[code, 0, 0, 0, 0][..], &forged_body].concat();
        let tag = tag(&mac_key, &covered);
        let forged = [&covered[5 - format.offset_len()..], &tag].concat();
        let error = refused(&mut receiver, &forged, format);
        assert!(matches!(error, Error::NotAuthentic), "{format:?}: {error}");
    }
    assert_eq!(
        decrypt(&mut receiver, &message, Format::Unordered).unwrap(),
        b"hello bob"
    );
}

/// An output that records what its pad holds at every write and flush. Its
/// writes fail if it is `broken`, and its flushes if it is `closed`.
struct Watching {
    /// A second handle to the pad's file. Sharing its position is safe: the
    /// pad seeks before it reads or writes.
    pad: File,
    data: Vec<u8>,
    /// Each event, with the bytes of `data` that it is about (none for a
    /// flush) and the pad as it was at the time.
    seen: Vec<(&'static str, Range<usize>, Vec<u8>)>,
    broken: bool,
    closed: bool,
}

impl Watching {
    fn new(pad: &Pad) -> Watching {
        Watching {
            pad: pad.file.try_clone().unwrap(),
            data: Vec::new(),
            seen: Vec::new(),
            broken: false,
            closed: false,
        }
    }

    fn see(&mut self, event: &'static str, len: usize) {
        let at = self.data.len();
        self.seen.push((event, at..at + len, contents(&self.pad)));
    }

    /// The events in order, with repeats collapsed.
    fn events(&self) -> Vec<&'static str> {
        let mut events: Vec<_> = self.seen.iter().map(|(event, ..)| *event).collect();
        events.dedup();
        events
    }
}

impl Write for Watching {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.broken {
            return Err(io::Error::other("the write failed"));
        }
        self.see("written", buf.len());
        self.data.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.closed {
            return Err(io::Error::other("the flush failed"));
        }
        self.see("flushed", 0);
        Ok(())
    }
}

/// A fresh pad of `len` bytes in which a message has spent `cells` and
/// erased the first `erased` of them: those are zeros, and the rest have
/// lost their MAC bytes and nothing else.
fn spent_in(len: usize, cells: Range<usize>, erased: usize) -> Vec<u8> {
    let mut bytes = erased_in(len, cells.start..cells.start + erased);
    for cell in cells {
        bytes[cell * CELL_LEN..][..MAC_KEY_LEN].fill(0);
    }
    bytes
}

#[test]
fn each_batch_of_cells_is_erased_before_what_it_encrypted_is_released() {
    let mut sender = pad(LONG_CELLS + 10, 1);
    let mut output = Watching::new(&sender);
    sender
        .encrypt(
            Cursor::new(longest_data()),
            &mut output,
            Format::Unordered,
            block(1),
        )
        .unwrap();
    // The offset, the body, and the tag.
    assert_eq!(output.data.len(), 4 + 4 + LONG + TAG_LEN);
    assert_eq!(output.events(), ["written", "flushed"]);
    let mut erased = Vec::new();
    for (event, bytes, pad) in &output.seen {
        // The cells that have encrypted something by the end of this write:
        // the body starts after the 4 bytes of the offset.
        let cells = bytes.end.saturating_sub(4).div_ceil(CELL_BODY);
        // Their batches are erased, the first before anything is written.
        // The cells after them are spent, but still hold their pad.
        let batches = cells.div_ceil(BATCH).max(1);
        let gone = (batches * BATCH).min(LONG_CELLS);
        assert!(
            *pad == spent_in(pad.len(), 1..1 + LONG_CELLS, gone),
            "{event} at {bytes:?}"
        );
        assert!(bytes.len() <= BATCH * CELL_BODY, "{event} at {bytes:?}");
        erased.push(gone);
    }
    erased.dedup();
    assert_eq!(erased, [BATCH, 2 * BATCH, LONG_CELLS]);
    assert_erased(&sender, 1..1 + LONG_CELLS);
}

#[test]
fn the_data_is_written_out_before_the_pad_is_erased() {
    let data = longest_data();
    let message = encrypt(
        &mut pad(LONG_CELLS + 10, 1),
        &data,
        Format::Unordered,
        block(1),
    )
    .unwrap();
    let mut receiver = pad(LONG_CELLS + 10, 0);
    let mut output = Watching::new(&receiver);
    receiver
        .decrypt(None, Cursor::new(&message), &mut output, Format::Unordered)
        .unwrap();
    assert!(output.data == data, "the data came out wrong");
    // The output is written to and flushed while the pad is whole, so that a
    // failure of either costs nothing. The data comes a batch at a time.
    assert_eq!(output.events(), ["written", "flushed"]);
    for (event, bytes, pad) in &output.seen {
        assert!(*pad == erased_in(pad.len(), 0..0), "{event} at {bytes:?}");
        assert!(bytes.len() <= BATCH * CELL_BODY, "{event} at {bytes:?}");
    }
    assert!(output.seen.len() > 3, "the data came in one piece");
    assert_eq!(receiver.offset as usize, 1 + LONG_CELLS);
    assert_erased(&receiver, 1..1 + LONG_CELLS);
}

/// A receiver is told that a message's pad is about to be erased once the
/// message is authentic, while the pad is still as it was: after the data is
/// out, or with nothing written for a message that was decrypted before.
/// It isn't told of a message whose pad is kept.
#[test]
fn a_receiver_is_told_just_before_the_pad_is_erased() {
    let data = [9u8; 2000];
    for format in FORMATS {
        // Cells 3 to 5.
        let message = encrypt(&mut pad(8, 3), &data, format, Padding::Padme).unwrap();
        let mut forged = message.clone();
        *forged.last_mut().unwrap() ^= 1;

        // Each time the caller is told: whether the pad is as it was, and
        // what has been written. `writable` is whether the output can be
        // written to.
        let told_of = |receiver: &mut Pad, message: &[u8], writable: bool| {
            let before = contents(&receiver.file);
            // Reading through these doesn't disturb the pad, which is sought
            // before every read and write, or the output, which is written
            // by then.
            let pad_seen = receiver.file.try_clone().unwrap();
            let output = temp_file(&[], writable);
            let written = output.try_clone().unwrap();
            let mut told = Vec::new();
            let result = receiver.decrypt_with(None, Cursor::new(message), &output, format, || {
                told.push((contents(&pad_seen) == before, contents(&written)));
            });
            (result, told)
        };

        // A message that is decrypted: once, with all of the data out.
        let mut receiver = pad(8, 3);
        let (result, told) = told_of(&mut receiver, &message, true);
        result.unwrap();
        assert_eq!(told, [(true, data.to_vec())]);
        assert_eq!(receiver.offset, 6);
        assert_erased(&receiver, 3..6);

        // One that was decrypted before, and whose erasure is finished: once,
        // with nothing written.
        let mut receiver = pad(8, 3);
        lose_mac_bytes(&receiver, &[5]);
        let (result, told) = told_of(&mut receiver, &message, true);
        let error = result.unwrap_err();
        assert!(
            matches!(error, Error::AlreadyDecrypted { cell: 5 }),
            "{error}"
        );
        assert_eq!(told, [(true, Vec::new())]);
        assert_eq!(receiver.offset, 6);
        assert_erased(&receiver, 3..6);

        // Not of a forgery, of a message whose MAC key is gone (though what
        // is left of its cells is erased), or of one whose data can't be
        // written.
        let mut receiver = pad(8, 3);
        let (result, told) = told_of(&mut receiver, &forged, true);
        let error = result.unwrap_err();
        assert!(matches!(error, Error::NotAuthentic), "{error}");
        assert_eq!(told, []);

        lose_mac_bytes(&receiver, &[3, 4, 5]);
        let (result, told) = told_of(&mut receiver, &message, true);
        let error = result.unwrap_err();
        assert!(matches!(error, Error::Erased { cell: 3 }), "{error}");
        assert_eq!(told, []);
        assert_erased(&receiver, 3..6);

        let mut receiver = pad(8, 3);
        let (result, told) = told_of(&mut receiver, &message, false);
        let error = result.unwrap_err();
        assert!(matches!(error, Error::Output(_)), "{error}");
        assert_eq!(told, []);
        assert_eq!(receiver.offset, 3);
        assert_erased(&receiver, 0..0);
    }
}

/// An input that reads differently the second time.
struct Fickle {
    message: Failing,
    change: Change,
    /// How many times it was sought to a place counted from its start: once
    /// when its length is measured, and again for its second reading.
    sought: u32,
}

/// How a [`Fickle`] input changes for its second reading.
#[derive(Clone, Copy, Debug)]
enum Change {
    /// The byte here is different.
    Flipped(usize),
    /// It ends after this many bytes.
    CutShort(usize),
    /// Its reads fail once this many bytes of it have been read.
    Failing(usize),
}

impl Fickle {
    fn new(message: &[u8], change: Change) -> Fickle {
        Fickle {
            message: Failing {
                data: Cursor::new(message.to_vec()),
                good: u64::MAX,
            },
            change,
            sought: 0,
        }
    }
}

impl Read for Fickle {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.message.read(buf)
    }
}

impl Seek for Fickle {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        if let SeekFrom::Start(_) = to {
            self.sought += 1;
            if self.sought == 2 {
                match self.change {
                    Change::Flipped(at) => self.message.data.get_mut()[at] ^= 1,
                    Change::CutShort(len) => self.message.data.get_mut().truncate(len),
                    Change::Failing(good) => self.message.good = good as u64,
                }
            }
        }
        self.message.seek(to)
    }
}

#[test]
fn a_message_that_changes_between_its_two_readings_is_caught() {
    for format in FORMATS {
        // Three cells.
        let message = encrypt(&mut pad(8, 2), &[9; 2000], format, Padding::Padme).unwrap();
        // In the first cell, in the last, and in the tag. A message that
        // ends early has changed too: it was read to its end the first time.
        let places = [10, 2030, message.len() - 1];
        let flipped = places.map(Change::Flipped);
        for change in flipped.into_iter().chain(places.map(Change::CutShort)) {
            let mut receiver = pad(8, 2);
            let input = Fickle::new(&message, change);
            let result = receiver.decrypt(None, input, io::sink(), format);
            assert!(
                matches!(result, Err(Error::Changed)),
                "{format:?}, {change:?}"
            );
            // No pad is erased for it, so the message itself still decrypts.
            assert_eq!(receiver.offset, 2);
            assert_erased(&receiver, 0..0);
            assert_eq!(decrypt(&mut receiver, &message, format).unwrap(), [9; 2000]);
        }
    }
}

/// An output that truncates the pad to `cells` cells when it is written to.
struct Cutting {
    pad: File,
    cells: usize,
    data: Vec<u8>,
}

impl Write for Cutting {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.pad.set_len((self.cells * CELL_LEN) as u64)?;
        self.data.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_second_reading_that_fails_has_written_what_it_got_to() {
    let data = longest_data();
    let sent = encrypt(
        &mut pad(LONG_CELLS + 10, 1),
        &data,
        Format::Sequential,
        block(1),
    );
    let message = sent.unwrap();
    // The data of the first batch of cells is out by the time that the
    // second batch is read, which is where each of these fails.
    let first = BATCH * CELL_BODY - 4;
    let later = BATCH * CELL_BODY + 500;

    for change in [Change::CutShort(later), Change::Failing(later)] {
        let mut receiver = pad(LONG_CELLS + 10, 1);
        let mut written = Vec::new();
        let input = Fickle::new(&message, change);
        let result = receiver.decrypt(None, input, &mut written, Format::Sequential);
        match change {
            Change::Failing(_) => assert!(matches!(result, Err(Error::Input(_))), "{result:?}"),
            _ => assert!(matches!(result, Err(Error::Changed)), "{result:?}"),
        }
        assert!(written == data[..first], "{change:?}");
        assert_eq!(receiver.offset, 1);
        assert_erased(&receiver, 0..0);
        let again = decrypt(&mut receiver, &message, Format::Sequential).unwrap();
        assert!(again == data, "{change:?}");
    }

    // A pad that loses its second batch of cells during the second reading.
    let mut receiver = pad(LONG_CELLS + 10, 1);
    let mut output = Cutting {
        pad: receiver.file.try_clone().unwrap(),
        cells: 1 + BATCH,
        data: Vec::new(),
    };
    let result = receiver.decrypt(None, Cursor::new(&message), &mut output, Format::Sequential);
    assert!(matches!(result, Err(Error::Pad(_))), "{result:?}");
    assert!(output.data == data[..first]);
    assert_eq!(receiver.offset, 1);
    assert!(contents(&receiver.file) == pad_bytes(1 + BATCH));
}

/// An input whose reads fail once `good` bytes of it have been read.
struct Failing {
    data: Cursor<Vec<u8>>,
    good: u64,
}

impl Read for Failing {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.good.saturating_sub(self.data.position());
        if left == 0 {
            return Err(io::Error::other("the read failed"));
        }
        let len = buf.len().min(left as usize);
        self.data.read(&mut buf[..len])
    }
}

impl Seek for Failing {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.data.seek(to)
    }
}

#[test]
fn input_that_fails_costs_a_sender_nothing_until_the_pad_is_spent() {
    let failing = |good| Failing {
        data: Cursor::new(vec![7; LONG]),
        good,
    };
    // The data of the first batch of cells is read before anything is
    // erased: what fails there has cost nothing.
    let first = (BATCH * CELL_BODY - 4) as u64;
    let mut sender = pad(LONG_CELLS + 10, 1);
    let before = contents(&sender.file);
    let mut message = Vec::new();
    for good in [0, 1500, first - 1] {
        let result = sender.encrypt(failing(good), &mut message, Format::Unordered, block(1));
        assert!(matches!(result, Err(Error::Input(_))), "{good}");
        assert!(message.is_empty(), "{good}");
        assert_eq!(sender.offset, 1, "{good}");
        assert!(contents(&sender.file) == before, "{good}");
    }

    // Input that fails in the second batch costs the message: its pad is
    // spent, and only what the first batch encrypted was written.
    let result = sender.encrypt(
        failing(first + 500),
        &mut message,
        Format::Unordered,
        block(1),
    );
    assert!(matches!(result, Err(Error::Input(_))));
    assert_eq!(message.len(), 4 + BATCH * CELL_BODY);
    assert_eq!(sender.offset as usize, 1 + LONG_CELLS);
    let now = contents(&sender.file);
    assert!(now == spent_in(now.len(), 1..1 + LONG_CELLS, BATCH));
    // None of those cells encrypts anything else: the first and the last of
    // the batch that is gone, and of the cells that have only lost their MAC
    // bytes.
    for cell in [1, BATCH, BATCH + 1, LONG_CELLS] {
        sender.offset = cell as u32;
        let error = unsent(&mut sender, b"x", Format::Unordered, Padding::Padme);
        assert!(
            matches!(error, Error::Erased { cell: c } if c as usize == cell),
            "{error}"
        );
    }
    // What was written isn't a valid message.
    let mut receiver = pad(LONG_CELLS + 10, 1);
    let error = refused(&mut receiver, &message, Format::Unordered);
    assert!(matches!(error, Error::NotAuthentic), "{error}");
}

/// A caller is told that the pad is about to be erased once nothing can
/// refuse the message any more, and before anything is erased.
#[test]
fn a_caller_is_told_just_before_the_pad_is_erased() {
    // Not of a message that isn't encrypted: one with no room, one that
    // would run into an erased cell, and one whose input fails in its first
    // batch.
    let mut sender = pad(LONG_CELLS + 10, 1);
    lose_mac_bytes(&sender, &[LONG_CELLS + 5]);
    let before = contents(&sender.file);
    for (offset, len, good, why) in [
        (1, LONG + 10 * CELL_LEN, u64::MAX, "no room"),
        (10, LONG, u64::MAX, "an erased cell"),
        (1, 3000, 1500, "input that fails"),
    ] {
        sender.offset = offset;
        let input = Failing {
            data: Cursor::new(vec![7; len]),
            good,
        };
        let mut told = false;
        let result = sender.encrypt_with(input, io::sink(), Format::Unordered, block(1), || {
            told = true
        });
        assert!(result.is_err(), "{why}");
        assert!(!told, "{why}");
        assert_eq!(sender.offset, offset, "{why}");
        assert!(contents(&sender.file) == before, "{why}");
    }

    // Once, of a message of several batches and of an empty one, with the
    // pad still whole: so nothing that it encrypts has been written either.
    for data in [longest_data(), Vec::new()] {
        let mut sender = pad(LONG_CELLS + 10, 1);
        let before = contents(&sender.file);
        // Reading through this doesn't disturb the pad, which is sought
        // before every read and write.
        let seen = sender.file.try_clone().unwrap();
        let mut whole = Vec::new();
        let mut message = Vec::new();
        sender
            .encrypt_with(
                Cursor::new(&data),
                &mut message,
                Format::Unordered,
                block(1),
                || whole.push(contents(&seen) == before),
            )
            .unwrap();
        assert_eq!(whole, [true], "{} bytes", data.len());
        assert!(contents(&sender.file) != before);
        let mut receiver = pad(LONG_CELLS + 10, 0);
        let received = decrypt(&mut receiver, &message, Format::Unordered).unwrap();
        assert!(received == data, "{} bytes came back wrong", data.len());
    }
}

#[test]
fn a_pad_that_cannot_be_erased_encrypts_nothing() {
    let mut sender = Pad {
        file: temp_file(&pad_bytes(8), false),
        offset: 1,
    };
    let (result, message) =
        try_encrypt(&mut sender, &[7; 2000], Format::Sequential, Padding::Padme);
    assert!(matches!(result, Err(Error::Erase(_))));
    // The pad counts as spent, though nothing was erased.
    assert!(message.is_empty());
    assert_eq!(sender.offset, 4);
    assert!(contents(&sender.file) == pad_bytes(8));

    // A receiver erases its pad last, so the data is out by then.
    let message = encrypt(
        &mut pad(8, 1),
        &[7; 2000],
        Format::Sequential,
        Padding::Padme,
    )
    .unwrap();
    let mut receiver = Pad {
        file: temp_file(&pad_bytes(8), false),
        offset: 1,
    };
    let (result, data) = try_decrypt(&mut receiver, None, &message, Format::Sequential);
    assert!(matches!(result, Err(Error::Erase(_))));
    assert_eq!(data, [7; 2000]);
    assert_eq!(receiver.offset, 4);
    assert!(contents(&receiver.file) == pad_bytes(8));
}

/// A file in append mode writes at its end wherever it was sought to, and
/// reports success, so an erasure of it erases nothing.
#[test]
fn a_pad_that_was_not_erased_is_not_said_to_be() {
    // Eight cells, and all but 24 bytes of a ninth.
    let mut key = pad_bytes(9);
    key.truncate(8 * CELL_LEN + 1000);
    let appending = |bytes: &[u8], offset: u32| Pad {
        file: temp_file_with(bytes, OpenOptions::new().read(true).append(true)),
        offset,
    };
    // The pad itself is unchanged. The zeros went after it and were removed
    // again: left there, they would complete the ninth cell, whose MAC bytes
    // would be pad and whose last 24 bytes would encrypt nothing. (Only Unix
    // is known to let a file that is open for appending be truncated.)
    let as_it_was = |pad: &Pad, was: &[u8]| {
        let now = contents(&pad.file);
        now[..was.len()] == *was && (now.len() == was.len() || !cfg!(unix))
    };
    let unerased = |pad: &Pad| as_it_was(pad, &key);

    // A sender finds out before it uses any of the pad.
    let mut sender = appending(&key, 1);
    let (result, message) =
        try_encrypt(&mut sender, &[7; 2000], Format::Sequential, Padding::Padme);
    let Err(Error::Erase(error)) = result else {
        panic!("{result:?}");
    };
    assert!(error.to_string().contains("append mode"), "{error}");
    assert!(message.is_empty());
    assert_eq!(sender.offset, 4);
    assert!(unerased(&sender));

    // A receiver finds out after it has written the data.
    let message = encrypt(
        &mut pad(8, 1),
        &[7; 2000],
        Format::Sequential,
        Padding::Padme,
    )
    .unwrap();
    let mut receiver = appending(&key, 1);
    let (result, data) = try_decrypt(&mut receiver, None, &message, Format::Sequential);
    let Err(Error::Erase(error)) = result else {
        panic!("{result:?}");
    };
    assert!(error.to_string().contains("append mode"), "{error}");
    assert_eq!(data, [7; 2000]);
    assert_eq!(receiver.offset, 4);
    assert!(unerased(&receiver));

    // Nor is an interrupted erasure finished there, or said to be.
    let mut cut_off = key.clone();
    cut_off[CELL_LEN..][..MAC_KEY_LEN].fill(0);
    let mut receiver = appending(&cut_off, 1);
    let (result, data) = try_decrypt(&mut receiver, None, &message, Format::Sequential);
    assert!(matches!(result, Err(Error::Pad(_))), "{result:?}");
    assert!(data.is_empty());
    assert_eq!(receiver.offset, 1);
    assert!(as_it_was(&receiver, &cut_off));
}

/// A late unordered message leaves the offset where it is, so only the
/// error tells a pad that couldn't be read (nothing written) from one that
/// couldn't be erased (data written).
#[test]
fn the_error_tells_whether_the_pad_was_spent() {
    let message = encrypt(&mut pad(8, 1), b"late", Format::Unordered, Padding::Padme).unwrap();
    let key = pad_bytes(8);

    let mut unreadable = Pad {
        file: temp_file_with(&key, OpenOptions::new().write(true)),
        offset: 6,
    };
    let (result, data) = try_decrypt(&mut unreadable, None, &message, Format::Unordered);
    assert!(matches!(result, Err(Error::Pad(_))), "{result:?}");
    assert!(data.is_empty());
    assert_eq!(unreadable.offset, 6);

    let mut unwritable = Pad {
        file: temp_file(&key, false),
        offset: 6,
    };
    let (result, data) = try_decrypt(&mut unwritable, None, &message, Format::Unordered);
    assert!(matches!(result, Err(Error::Erase(_))), "{result:?}");
    assert_eq!(data, b"late");
    assert_eq!(unwritable.offset, 6);
}

#[test]
fn output_that_fails_costs_a_receiver_nothing() {
    // Two cells.
    let message = encrypt(
        &mut pad(8, 0),
        &[5; 1500],
        Format::Sequential,
        Padding::Padme,
    )
    .unwrap();
    for failure in ["write", "flush"] {
        let mut receiver = pad(8, 0);
        let mut output = Watching::new(&receiver);
        output.broken = failure == "write";
        output.closed = failure == "flush";
        let result = receiver.decrypt(None, Cursor::new(&message), &mut output, Format::Sequential);
        assert!(matches!(result, Err(Error::Output(_))), "{failure}");
        assert_eq!(receiver.offset, 0);
        assert_erased(&receiver, 0..0);

        assert_eq!(
            decrypt(&mut receiver, &message, Format::Sequential).unwrap(),
            [5; 1500]
        );
        assert_erased(&receiver, 0..2);
    }

    // A sender has erased the pad by the time it writes anything, so any
    // output failure costs the message.
    for failure in ["write", "flush"] {
        let mut sender = pad(8, 0);
        let mut output = Watching::new(&sender);
        output.broken = failure == "write";
        output.closed = failure == "flush";
        let result = sender.encrypt(
            Cursor::new([5u8; 1500]),
            &mut output,
            Format::Sequential,
            Padding::Padme,
        );
        assert!(matches!(result, Err(Error::Output(_))), "{failure}");
        assert_eq!(sender.offset, 2);
        assert_erased(&sender, 0..2);
    }
}

#[test]
fn formats_have_the_codes_that_tags_cover() {
    assert_eq!(Format::Unordered as u8, 1);
    assert_eq!(Format::Sequential as u8, 2);
    for format in FORMATS {
        assert_eq!(Format::from_code(format as u8), Some(format));
    }
    for code in [0, 3, b'1', 0x80, 0xFF] {
        assert_eq!(Format::from_code(code), None);
    }
}

#[test]
fn an_unordered_message_states_its_offset() {
    let send = |format| encrypt(&mut pad(8, 3), b"x", format, Padding::Padme).unwrap();
    let message = send(Format::Unordered);
    assert_eq!(Format::Unordered.stated_offset(&message), Some(3));
    assert_eq!(Format::Unordered.stated_offset(&message[..4]), Some(3));
    for len in 0..4 {
        assert_eq!(Format::Unordered.stated_offset(&message[..len]), None);
    }
    let stated = Format::Unordered.stated_offset(&[0x78, 0x56, 0x34, 0x12, 0xFF]);
    assert_eq!(stated, Some(0x1234_5678));

    let message = send(Format::Sequential);
    assert_eq!(Format::Sequential.stated_offset(&message), None);
}

#[test]
fn padme_is_the_default_padding() {
    assert_eq!(Padding::default(), Padding::Padme);
}

#[test]
fn short_messages_are_padded_to_a_multiple_of_64_bytes() {
    for (len, padded) in [
        (1, 64),
        // An empty message in either format.
        (20, 64),
        (24, 64),
        (64, 64),
        (65, 128),
        (129, 192),
        (1000, 1024),
        (1025, 1088),
        (1984, 1984),
        (1985, 2048),
        (2047, 2048),
    ] {
        assert_eq!(Padding::Padme.padded_len(len), Some(padded), "{len} bytes");
    }
    for len in 1..SHORT_LEN {
        let padded = Padding::Padme.padded_len(len).unwrap();
        assert!(padded.is_multiple_of(64), "{len} bytes");
        assert!((len..len + 64).contains(&padded), "{len} bytes");
    }
}

#[test]
fn longer_messages_are_padded_as_padme_pads_them() {
    // Values from the reference implementation.
    for (len, padded) in [
        (2048, 2048),
        (2049, 2176),
        (2176, 2176),
        (2177, 2304),
        (4095, 4096),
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
        assert_eq!(Padding::Padme.padded_len(len), Some(padded), "{len} bytes");
    }
    assert_eq!(Padding::Padme.padded_len(u64::MAX - (1 << 57) + 2), None);
    assert_eq!(Padding::Padme.padded_len(u64::MAX), None);

    // The two rules meet at `SHORT_LEN`, where Padmé's multiple doubles from
    // 64.
    assert_eq!(
        Padding::Padme.padded_len(SHORT_LEN + 1),
        Some(SHORT_LEN + 2 * 64)
    );

    let mut last = 0;
    for len in (SHORT_LEN..70_000).chain((1 << 32) - 5000..(1 << 32) + 5000) {
        let padded = Padding::Padme.padded_len(len).unwrap();
        // Padding adds less than 1/16, and is monotonic and idempotent.
        assert!(padded >= len && (padded - len) * 16 < len, "{len} bytes");
        assert!(padded >= last, "{len} bytes");
        last = padded;
        assert_eq!(
            Padding::Padme.padded_len(padded),
            Some(padded),
            "{len} bytes"
        );
    }
    // 16 padded lengths from one power of two to the next, and 32 from
    // 65536 bytes.
    for (e, lengths) in [(11, 16), (15, 16), (16, 32), (20, 32)] {
        let mut padded: Vec<u64> = ((1u64 << e) + 1..=1 << (e + 1))
            .map(|len| Padding::Padme.padded_len(len).unwrap())
            .collect();
        padded.dedup();
        assert_eq!(padded.len(), lengths, "2^{e}");
    }
}

#[test]
fn padding_counts_what_is_of_a_fixed_size() {
    for (format, fixed) in [(Format::Unordered, 24), (Format::Sequential, 20)] {
        let len = |data_len, padding| format.message_len(data_len, padding).unwrap();
        assert_eq!(len(0, Padding::Padme), 64, "{format:?}");
        for data_len in (0..5000).chain(65_000..66_000) {
            assert_eq!(
                Some(len(data_len, Padding::Padme)),
                Padding::Padme.padded_len(data_len + fixed),
                "{format:?}, {data_len} bytes"
            );
        }
        // A block of 1 is no padding.
        for data_len in [0, 1, 40, 64, 1000, 5000] {
            assert_eq!(len(data_len, block(1)), fixed + data_len);
        }
        for size in [2, 7, 64, 100, 512, 1000, 4096, 1 << 20] {
            for data_len in [0, 1, 40, 41, 2047, 2048, 5000, 70_000, 1 << 21] {
                let padded = len(data_len, block(size));
                let unpadded = fixed + data_len;
                assert!(padded.is_multiple_of(size), "{size}: {data_len} bytes");
                assert!((unpadded..unpadded + size).contains(&padded));
            }
        }
        assert_eq!(len(512 - fixed, block(512)), 512);
        assert_eq!(len(513 - fixed, block(512)), 1024);
        // A block longer than the message gives one block, however large:
        // it is the pad that refuses a message with no room.
        for size in [1 << 40, 1 << 63, (1 << 63) + 1, u64::MAX] {
            for data_len in [0, 1, MAX_DATA_LEN] {
                assert_eq!(len(data_len, block(size)), size);
            }
        }

        // The limit is on the data alone: the padded message is longer.
        assert_eq!(MAX_DATA_LEN, 4_294_967_295);
        assert_eq!(len(MAX_DATA_LEN, Padding::Padme), (1 << 32) + (1 << 26));
        for data_len in [MAX_DATA_LEN + 1, 1 << 40, u64::MAX] {
            for padding in [Padding::Padme, block(1), block(64)] {
                let refused = format.message_len(data_len, padding);
                assert!(matches!(refused, Err(Error::TooLarge)), "{data_len} bytes");
            }
        }
    }
    // The formats differ in length only where the offset takes an unordered
    // message past a multiple of the padding.
    let lens =
        |data_len| FORMATS.map(|format| format.message_len(data_len, Padding::Padme).unwrap());
    assert_eq!(lens(40), [64, 64]);
    assert_eq!(lens(41), [128, 64]);
    assert_eq!(lens(44), [128, 64]);
    assert_eq!(lens(45), [128, 128]);
    assert_eq!(MAX_PAD_LEN, 4_398_046_510_080);
}
