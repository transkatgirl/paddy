use std::{
    fs::{File, OpenOptions},
    io::{self},
    iter,
    path::Path,
};

use arrayref::array_ref;
use ctutils::CtEq;
use fs4::{FileExt, TryLockError};
use memmap2::MmapMut;
use polyval::{Polyval, universal_hash::UniversalHash};

pub const CELL_SIZE: usize = 1024;
pub const TAG_SIZE: usize = polyval::BLOCK_SIZE;
pub const KEY_SIZE: usize = polyval::KEY_SIZE + TAG_SIZE;

pub struct Pad<T, H>
where
    T: AsMut<[u8]> + AsRef<[u8]>,
{
    pub pad: T,
    pub handle: H,
}

impl Pad<MmapMut, File> {
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref();

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .append(false)
            .create(false)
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

impl From<Vec<u8>> for Pad<Vec<u8>, ()> {
    fn from(value: Vec<u8>) -> Self {
        Self {
            pad: value,
            handle: (),
        }
    }
}

impl<'a> From<&'a mut [u8]> for Pad<&'a mut [u8], ()> {
    fn from(value: &'a mut [u8]) -> Self {
        Self {
            pad: value,
            handle: (),
        }
    }
}

impl<T, H> Pad<T, H>
where
    T: AsMut<[u8]> + AsRef<[u8]>,
{
    pub fn len(&self) -> u32 {
        self.pad
            .as_ref()
            .as_chunks::<CELL_SIZE>()
            .0
            .len()
            .min(u32::MAX as usize) as u32
    }
    pub fn is_empty(&self) -> bool {
        self.pad.as_ref().as_chunks::<CELL_SIZE>().0.is_empty()
    }
    fn allocate(&mut self, offset: u32, cells: u32) -> Option<(u32, &mut [[u8; CELL_SIZE]])> {
        let chunks = self.pad.as_mut().as_chunks_mut::<CELL_SIZE>().0;
        let offset = offset as usize;
        let cells = cells as usize;

        let mut position = None;
        let mut contiguous = 0;

        for (index, chunk) in chunks.iter().enumerate().skip(offset) {
            if index > u32::MAX as usize {
                break;
            }

            if array_ref![chunk, 0, KEY_SIZE] != &[0; KEY_SIZE] {
                contiguous += 1;
            } else {
                contiguous = 0;
            }

            if contiguous == cells {
                position = Some(index + 1 - contiguous);
                break;
            }
        }

        position.map(|p| (p as u32, &mut chunks[p..p + cells]))
    }
    fn get(&mut self, offset: u32, cells: u32) -> Option<&mut [[u8; CELL_SIZE]]> {
        let chunks = self.pad.as_mut().as_chunks_mut::<CELL_SIZE>().0;
        let offset = offset as usize;
        let cells = cells as usize;

        let pad = chunks.get_mut(offset..offset.checked_add(cells)?)?;

        pad.iter()
            .all(|chunk| array_ref![chunk, 0, KEY_SIZE] != &[0; KEY_SIZE])
            .then_some(pad)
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
        let cells = u32::try_from((padded_length).div_ceil(CELL_SIZE - KEY_SIZE))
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

        for cell in pad {
            *cell = [0; CELL_SIZE];
        }

        Ok(PadOperationOutput {
            offset: position,
            cells,
            data: encrypted,
        })
    }
    pub fn decrypt(
        &mut self,
        data: impl AsRef<[u8]>,
        offset: Option<u32>,
    ) -> Result<PadOperationOutput, String> {
        let data = data.as_ref();

        let body = data
            .len()
            .checked_sub(TAG_SIZE)
            .filter(|body| *body > 4)
            .ok_or_else(|| "input length is invalid".to_string())?;
        let cells = u32::try_from(body.div_ceil(CELL_SIZE - KEY_SIZE))
            .map_err(|_| "input is too large".to_string())?;
        if cells > self.len() {
            return Err("input is too large".to_string());
        }

        if let Some(position) = offset {
            if let Some(pad) = self.get(position, cells)
                && let Some(decrypted) = decrypt(position, pad, data)
            {
                for cell in pad {
                    *cell = [0; CELL_SIZE];
                }

                return Ok(PadOperationOutput {
                    offset: position,
                    cells,
                    data: decrypted,
                });
            }
        } else {
            let mut offset = 0;

            while let Some((position, pad)) = self.allocate(offset, cells) {
                if let Some(decrypted) = decrypt(position, pad, data) {
                    for cell in pad {
                        *cell = [0; CELL_SIZE];
                    }

                    return Ok(PadOperationOutput {
                        offset: position,
                        cells,
                        data: decrypted,
                    });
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
    pub data: Vec<u8>,
}

fn mac(mac_pad: &[u8; KEY_SIZE], position: u32, ciphertext: &[u8]) -> [u8; TAG_SIZE] {
    let mut hash = Polyval::new(array_ref![mac_pad, 0, polyval::KEY_SIZE].into());
    hash.update_padded(&position.to_le_bytes());
    hash.update_padded(ciphertext);
    hash.update_padded(&(ciphertext.len() as u64).to_le_bytes());

    let mut tag: [u8; TAG_SIZE] = hash.finalize().into();
    let mask = array_ref![mac_pad, polyval::KEY_SIZE, TAG_SIZE];
    tag.iter_mut().zip(mask).for_each(|(t, m)| *t ^= m);

    tag
}

fn encrypt(position: u32, pad: &[[u8; CELL_SIZE]], data: &[u8], padded_length: usize) -> Vec<u8> {
    let mut output = Vec::with_capacity(pad.len() * (CELL_SIZE - KEY_SIZE) + TAG_SIZE);

    let mac_pad = array_ref![pad[0], 0, KEY_SIZE];
    let data_pad = pad.iter().flat_map(|cell| &cell[KEY_SIZE..]).copied();

    let data = u32::try_from(data.len())
        .unwrap()
        .to_le_bytes()
        .into_iter()
        .chain(data.iter().copied())
        .chain(iter::repeat(0))
        .take(padded_length);

    output.extend(data.zip(data_pad).map(|(d, s)| d ^ s));
    output.extend(mac(mac_pad, position, &output));

    output
}

fn decrypt(position: u32, pad: &[[u8; CELL_SIZE]], data: &[u8]) -> Option<Vec<u8>> {
    let mac_pad = array_ref![pad[0], 0, KEY_SIZE];
    let data_pad = pad.iter().flat_map(|cell| &cell[KEY_SIZE..]).copied();

    let (data, tag) = data.split_at(data.len() - TAG_SIZE);
    let tag = tag.as_array::<TAG_SIZE>().unwrap();

    if !mac(mac_pad, position, data).ct_eq(tag).to_bool() {
        return None;
    }

    let mut output = Vec::with_capacity(data.len());

    let mut data = data.iter().copied().zip(data_pad).map(|(d, s)| d ^ s);

    let length = u32::from_le_bytes([
        data.next().unwrap(),
        data.next().unwrap(),
        data.next().unwrap(),
        data.next().unwrap(),
    ]) as usize;

    output.extend(data.take(length));

    if output.len() == length {
        Some(output)
    } else {
        None
    }
}

pub const OFFSET_MESSAGE_FOOTER: &[u8; 8] = b"PADDYMSG";

pub fn encode_offset_message(mut data: Vec<u8>, offset: u32) -> Vec<u8> {
    data.extend(offset.to_le_bytes());
    data.extend(OFFSET_MESSAGE_FOOTER);
    data
}

pub fn decode_offset_message(mut data: Vec<u8>) -> (Vec<u8>, Option<u32>) {
    if let Some(footer_offset) = data.len().checked_sub(OFFSET_MESSAGE_FOOTER.len() + 4)
        && data.ends_with(OFFSET_MESSAGE_FOOTER)
    {
        let offset = u32::from_le_bytes(*array_ref![&data[footer_offset..], 0, 4]);

        data.truncate(footer_offset);

        (data, Some(offset))
    } else {
        (data, None)
    }
}
