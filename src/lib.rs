use std::{
    array,
    fs::{File, OpenOptions},
    io::{self},
    iter,
    ops::Deref,
    path::Path,
};

use arrayref::array_ref;
use ctutils::CtEq;
use memmap2::MmapMut;
use polyval::{Polyval, universal_hash::UniversalHash};
use zeroize::{Zeroize, Zeroizing};

pub const CELL_SIZE: usize = 1024;
pub const TAG_SIZE: usize = polyval::BLOCK_SIZE;
pub const KEY_SIZE: usize = polyval::KEY_SIZE + TAG_SIZE;
pub const DATA_SIZE: usize = CELL_SIZE - KEY_SIZE;

pub struct Pad<T: AsMut<[u8]> + AsRef<[u8]>, H> {
    pub pad: T,
    pub handle: H,
}

impl Pad<MmapMut, File> {
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref();

        let file = OpenOptions::new().read(true).write(true).open(path)?;

        file.try_lock().map_err(io::Error::from)?;

        Ok(Self {
            pad: unsafe { MmapMut::map_mut(&file)? },
            handle: file,
        })
    }
    pub fn sync(&mut self) -> io::Result<()> {
        self.pad.flush()?;
        self.handle.sync_data()
    }
}

impl<T: AsMut<[u8]> + AsRef<[u8]>> From<T> for Pad<T, ()> {
    fn from(pad: T) -> Self {
        Self { pad, handle: () }
    }
}

impl<T: AsMut<[u8]> + AsRef<[u8]>, H> Pad<T, H> {
    fn cells(&self) -> &[[u8; CELL_SIZE]] {
        self.pad.as_ref().as_chunks::<CELL_SIZE>().0
    }
    fn cells_mut(&mut self) -> &mut [[u8; CELL_SIZE]] {
        self.pad.as_mut().as_chunks_mut::<CELL_SIZE>().0
    }
    pub fn len(&self) -> u32 {
        self.cells().len().min(u32::MAX as usize) as u32
    }
    pub fn is_empty(&self) -> bool {
        self.cells().is_empty()
    }
    fn allocate(&mut self, offset: u32, cells: u32) -> Option<(u32, &mut [[u8; CELL_SIZE]])> {
        let chunks = self.cells_mut();
        let offset = offset as usize;
        let cells = cells as usize;

        let mut contiguous = 0;

        for (index, chunk) in chunks.iter().enumerate().skip(offset) {
            if index >= u32::MAX as usize {
                break;
            }

            contiguous = if is_spent(chunk) { 0 } else { contiguous + 1 };

            if contiguous == cells {
                let position = index + 1 - cells;
                return Some((position as u32, &mut chunks[position..position + cells]));
            }
        }

        None
    }
    fn get(&mut self, offset: u32, cells: u32) -> Option<&mut [[u8; CELL_SIZE]]> {
        let pad = self
            .cells_mut()
            .get_mut(offset as usize..offset.checked_add(cells)? as usize)?;

        pad.iter().all(|chunk| !is_spent(chunk)).then_some(pad)
    }
    pub fn encrypt(
        &mut self,
        data: impl AsRef<[u8]>,
        min_length: Option<u32>,
    ) -> Result<PadOperationOutput, String> {
        let data = data.as_ref();

        let length = u32::try_from(data.len())
            .map_err(|_| format!("input must be <= {} bytes", u32::MAX))?;
        let padme = |length: usize| {
            let e = length.ilog2();
            let s = e.ilog2() + 1;
            let mask = (1usize << (e - s)) - 1;
            (length + mask) & !mask
        };
        let padded_length = padme(4 + length as usize + TAG_SIZE)
            .max(min_length.unwrap_or_default() as usize)
            .max(48)
            .next_multiple_of(TAG_SIZE)
            - TAG_SIZE;
        let cells = u32::try_from((padded_length).div_ceil(DATA_SIZE))
            .map_err(|_| format!("input must be <= {} bytes", u32::MAX))?;
        if cells > self.len() {
            return Err(format!(
                "pad does not contain enough space to allocate {cells} cells"
            ));
        }

        let (position, pad) = self.allocate(0, cells).ok_or_else(|| {
            format!("pad does not contain enough space to allocate {cells} cells")
        })?;

        let encrypted = encrypt(position, pad, data, padded_length);

        Ok(spend(position, pad, encrypted))
    }
    pub fn decrypt(
        &mut self,
        data: impl AsRef<[u8]>,
        offset: Option<u32>,
    ) -> Result<PadOperationOutput, String> {
        let data = data.as_ref();

        let cells = data
            .len()
            .checked_sub(TAG_SIZE)
            .filter(|body| *body >= 32 && body.is_multiple_of(TAG_SIZE))
            .and_then(|body| u32::try_from(body.div_ceil(DATA_SIZE)).ok())
            .filter(|cells| *cells <= self.len())
            .ok_or("input length is invalid")?;

        if let Some(position) = offset {
            if let Some(pad) = self.get(position, cells)
                && let Some(decrypted) = decrypt(position, pad, data)
            {
                return Ok(spend(position, pad, decrypted));
            }
        } else {
            let mut offset = 0;

            while let Some((position, pad)) = self.allocate(offset, cells) {
                if let Some(decrypted) = decrypt(position, pad, data) {
                    return Ok(spend(position, pad, decrypted));
                }

                let Some(next) = position.checked_add(1) else {
                    break;
                };
                offset = next;
            }
        }

        Err("unable to decrypt message; pad may be wrong, already used, or the message may be corrupted".to_string())
    }
}

pub struct PadOperationOutput {
    pub offset: u32,
    pub cells: u32,
    pub data: Zeroizing<Vec<u8>>,
}

fn is_spent(cell: &[u8; CELL_SIZE]) -> bool {
    // hack to handle 512 byte sectors
    array_ref![cell, 0, KEY_SIZE]
        .ct_eq(&[0; KEY_SIZE])
        .to_bool()
        || array_ref![cell, CELL_SIZE / 2, KEY_SIZE]
            .ct_eq(&[0; KEY_SIZE])
            .to_bool()
}

fn spend(offset: u32, pad: &mut [[u8; CELL_SIZE]], data: Zeroizing<Vec<u8>>) -> PadOperationOutput {
    pad.as_flattened_mut().zeroize();

    PadOperationOutput {
        offset,
        cells: pad.len() as u32,
        data,
    }
}

fn mac(cell: &[u8; CELL_SIZE], position: u32, ciphertext: &[u8]) -> Zeroizing<[u8; TAG_SIZE]> {
    let mut hash = Polyval::new(array_ref![cell, 0, polyval::KEY_SIZE].into());
    hash.update_padded(&position.to_le_bytes());
    hash.update_padded(ciphertext);
    hash.update_padded(&(ciphertext.len() as u64).to_le_bytes());

    let mut tag = hash.finalize();
    let masked = Zeroizing::new(array::from_fn(|i| tag[i] ^ cell[polyval::KEY_SIZE + i]));
    tag.zeroize();

    masked
}

fn encrypt(
    position: u32,
    pad: &[[u8; CELL_SIZE]],
    data: &[u8],
    padded_length: usize,
) -> Zeroizing<Vec<u8>> {
    let mut output = Zeroizing::new(Vec::with_capacity(
        pad.len() * DATA_SIZE + TAG_SIZE + OFFSET_MESSAGE_ADDED_SIZE,
    ));
    let data_pad = pad.iter().flat_map(|cell| &cell[KEY_SIZE..]).copied();

    let data = u32::try_from(data.len())
        .unwrap()
        .to_le_bytes()
        .into_iter()
        .chain(data.iter().copied())
        .chain(iter::repeat(0))
        .take(padded_length);

    output.extend(data.zip(data_pad).map(|(d, s)| d ^ s));
    let mac = mac(&pad[0], position, output.deref());
    output.extend(mac.iter());

    output
}

fn decrypt(position: u32, pad: &[[u8; CELL_SIZE]], data: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let (data, tag) = data.split_last_chunk::<TAG_SIZE>().unwrap();

    if mac(&pad[0], position, data).ct_ne(tag).to_bool() {
        return None;
    }

    let mut output = Zeroizing::new(Vec::with_capacity(data.len()));

    let data_pad = pad.iter().flat_map(|cell| &cell[KEY_SIZE..]);
    let mut data = data.iter().zip(data_pad).map(|(d, s)| d ^ s);

    let length = u32::from_le_bytes(array::from_fn(|_| data.next().unwrap())) as usize;

    output.extend(data.take(length));

    (output.len() == length).then_some(output)
}

pub const OFFSET_MESSAGE_FOOTER: &[u8; 8] = b"PADDYMSG";
pub const OFFSET_MESSAGE_ADDED_SIZE: usize = 4 + OFFSET_MESSAGE_FOOTER.len();

pub fn encode_offset_message(data: &mut Vec<u8>, offset: u32) {
    data.extend(offset.to_le_bytes());
    data.extend(OFFSET_MESSAGE_FOOTER);
}

pub fn decode_offset_message(data: &[u8]) -> (&[u8], Option<u32>) {
    if let Some(footer_offset) = data.len().checked_sub(OFFSET_MESSAGE_ADDED_SIZE)
        && footer_offset.is_multiple_of(TAG_SIZE)
        && data.ends_with(OFFSET_MESSAGE_FOOTER)
    {
        let offset = u32::from_le_bytes(*array_ref![&data[footer_offset..], 0, 4]);

        (&data[..footer_offset], Some(offset))
    } else {
        (data, None)
    }
}
