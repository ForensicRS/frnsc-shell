//! A walk over the directory of a compound file that reads nothing else of it: the header, the
//! directory sectors and the FAT and DIFAT sectors that locate them.

use std::io::{self, Read, Seek, SeekFrom};
use std::ops::ControlFlow;

use forensic_rs::prelude::*;
use frnsc_ole::Header;

use super::{ARTIFACT, MAX_JUMPLIST_ENTRIES};

/// The most directory entries and storages a file may have before it is opened.
const MAX_DIRECTORY_ENTRIES: usize = 2 * MAX_JUMPLIST_ENTRIES;
const MAX_STORAGES: usize = 2;
const HEADER_SIZE: usize = 512;
/// Sector numbers from here up are markers, not sectors.
const END_OF_CHAIN: u32 = 0xFFFF_FFFE;
const LAST_SECTOR: u32 = 0xFFFF_FFF9;

/// Passes each directory record of the compound file in `source`, `len` bytes long, to `visit`.
/// An `Err` means a read failed or there are too many entries or storages. A file that is not a
/// compound file, or whose chain leads nowhere, ends the walk with no error.
///
/// This is also a workaround for `frnsc_ole`: `OleFile::parse` builds the full path of every
/// directory entry, repeating the names of the storages above it, so nested storages make it use
/// memory with the square of the file's size. A Jump List has no storage: walk the directory
/// first and refuse a file with more than a couple. Whatever cannot be walked here,
/// `OleFile::parse` rejects. Remove the limits once frnsc-ole is fixed (tracked in the hub's
/// `docs/backlog.md`).
pub(crate) fn walk_directory<R: Read + Seek + ?Sized>(
    source: &mut R,
    len: u64,
    mut visit: impl FnMut(&[u8; 128]) -> ControlFlow<()>,
) -> ForensicResult<()> {
    if len < HEADER_SIZE as u64 {
        return Ok(());
    }
    let mut start = [0; HEADER_SIZE];
    source.seek(SeekFrom::Start(0))?;
    source.read_exact(&mut start)?;
    let Ok(header) = Header::parse(&start) else {
        return Ok(());
    };
    let Some(mut sector) = header.first_directory_sector else {
        return Ok(());
    };
    let size = header.sector_size;
    let sectors = (len / size as u64) as usize;

    // Where the FAT is: 109 places in the header, then the DIFAT chain, read as far as needed.
    let mut fat: Vec<u32> = (0..109)
        .filter_map(|i| word(start.get(76..)?, i))
        .filter(|&s| s <= LAST_SECTOR)
        .collect();
    let mut next_difat = header.first_difat_sector;
    let mut difat_left = sectors;
    let mut directory = vec![0; size];
    let mut table = vec![0; size];
    // The FAT sector in `table`.
    let mut cached = None;

    let (mut entries, mut storages) = (0, 0);
    for _ in 0..sectors {
        if !read_sector(source, len, sector, &mut directory)? {
            break;
        }
        let (records, _) = directory.as_chunks::<128>();
        entries += records.len();
        storages += records.iter().filter(|record| record[66] == 1).count();
        for (count, max) in [(entries, MAX_DIRECTORY_ENTRIES), (storages, MAX_STORAGES)] {
            if count > max {
                return Err(ForensicError::limit_exceeded(
                    ARTIFACT,
                    LimitExceeded::EntriesPerContainer {
                        at: count as u64,
                        max: max as u64,
                    },
                ));
            }
        }
        if records.iter().any(|record| visit(record).is_break()) {
            break;
        }

        let per_sector = size / 4;
        let index = sector as usize / per_sector;
        while index >= fat.len() && fat.len() <= sectors && difat_left > 0 {
            difat_left -= 1;
            // `table` is borrowed for the DIFAT sector.
            cached = None;
            let Some(difat) = next_difat else {
                break;
            };
            if !read_sector(source, len, difat, &mut table)? {
                break;
            }
            let links = per_sector - 1;
            fat.extend(
                (0..links)
                    .filter_map(|i| word(&table, i))
                    .filter(|&s| s <= LAST_SECTOR),
            );
            next_difat = word(&table, links).filter(|&s| s < END_OF_CHAIN);
        }
        let Some(&place) = fat.get(index) else {
            break;
        };
        if cached != Some(place) {
            if !read_sector(source, len, place, &mut table)? {
                break;
            }
            cached = Some(place);
        }
        match word(&table, sector as usize % per_sector) {
            Some(link) if link < END_OF_CHAIN => sector = link,
            _ => break,
        }
    }
    Ok(())
}

/// Fills `buffer` with a sector. `false` if the file does not reach that far.
fn read_sector<R: Read + Seek + ?Sized>(
    source: &mut R,
    len: u64,
    sector: u32,
    buffer: &mut [u8],
) -> io::Result<bool> {
    let size = buffer.len() as u64;
    let start = (u64::from(sector) + 1) * size;
    if start + size > len {
        return Ok(false);
    }
    source.seek(SeekFrom::Start(start))?;
    source.read_exact(buffer)?;
    Ok(true)
}

fn word(bytes: &[u8], index: usize) -> Option<u32> {
    let bytes = bytes.get(index * 4..)?.first_chunk::<4>()?;
    Some(u32::from_le_bytes(*bytes))
}
