//! `*.automaticDestinations-ms`: a compound file with a `DestList` stream and one link stream
//! per entry, named by the entry number in lowercase hexadecimal.

use std::collections::{BTreeMap, HashSet};

use forensic_rs::prelude::*;
use frnsc_ole::{Header, OleFile};

use super::destlist::{DestEntry, DestList, parse_destlist};
use super::{
    ARTIFACT, ItemBudget, MAX_JUMPLIST_ENTRIES, MAX_JUMPLIST_SIZE, invalid, too_many_entries,
    too_many_items,
};
use crate::lnk::{MAX_LNK_SIZE, ShellLink, has_trailing_data, parse_link};

const DEST_LIST: &str = "DestList";

/// One item of a Jump List: what `DestList` says of it, its link, or both.
#[derive(Debug)]
pub struct AutomaticEntry {
    /// `None` for a stream that no readable `DestList` entry names.
    pub dest: Option<DestEntry>,
    /// `None` for the reason `no_link` gives.
    pub link: Option<ShellLink>,
    /// Why there is no link; `None` when there is one.
    pub no_link: Option<NoLink>,
    /// The name of the entry's stream, when there is one.
    pub stream: Option<String>,
}

/// Why a `DestList` entry has no link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoLink {
    /// The file has no stream for the entry.
    NoStream,
    /// The stream could not be read as a link; [AutomaticDestinations::errors] says why.
    Unreadable,
    /// Not kept: [MAX_JUMPLIST_ITEMS](super::MAX_JUMPLIST_ITEMS) was spent.
    OverBudget,
    /// An earlier entry has the same number, and the stream with it.
    Repeated,
}

/// A decoded `*.automaticDestinations-ms` file.
#[derive(Debug)]
pub struct AutomaticDestinations {
    /// The `DestList` entries in their order, then the streams it does not name. An `Err` is a
    /// stream without a `DestList` entry that could not be read as a link.
    pub entries: Vec<ForensicResult<AutomaticEntry>>,
    /// Whether `DestList` was read in full. If not, an entry without one may be one it lists.
    pub dest_list_complete: bool,
    /// What else could not be read: empty for a sound file.
    pub errors: Vec<ForensicError>,
}

/// Decodes a whole `*.automaticDestinations-ms` file. An `Err` means there is no compound file
/// to read, or it is over a limit.
pub fn parse_automatic(data: Vec<u8>) -> ForensicResult<AutomaticDestinations> {
    parse_compound(data).map(|(list, _)| list)
}

/// The only way a compound file is opened here: `OleFile::parse` behind the guards.
fn open_compound(data: Vec<u8>) -> ForensicResult<OleFile> {
    if data.len() > MAX_JUMPLIST_SIZE {
        return Err(ForensicError::limit_exceeded(
            ARTIFACT,
            LimitExceeded::MaterializedBytes {
                at: data.len() as u64,
                max: MAX_JUMPLIST_SIZE as u64,
            },
        ));
    }
    check_directory(&data)?;
    OleFile::parse(data)
}

/// Whether `data` is a compound file that can be opened and has a `DestList` stream.
pub(crate) fn has_dest_list(data: Vec<u8>) -> bool {
    open_compound(data).is_ok_and(|ole| ole.stream_names().any(|name| name == DEST_LIST))
}

/// [parse_automatic], and the compound file it read, for its streams.
pub(crate) fn parse_compound(data: Vec<u8>) -> ForensicResult<(AutomaticDestinations, OleFile)> {
    let budget = data.len() as u64;
    let mut streams = Streams {
        ole: open_compound(data)?,
        budget,
        errors: Vec::new(),
        items: ItemBudget::default(),
        full: false,
        dest_list_complete: false,
    };

    let mut has_dest_list = false;
    let mut numbered = BTreeMap::new();
    let mut odd = Vec::new();
    let mut named = 0;
    for name in streams.ole.stream_names() {
        named += 1;
        if name == DEST_LIST {
            has_dest_list = true;
        } else if let Some(number) = entry_number(name) {
            numbered.insert(number, name.to_string());
        } else {
            odd.push(name.to_string());
        }
    }
    let unreachable = streams.ole.stream_count().saturating_sub(named);
    if unreachable > 0 {
        let what = format!("{unreachable} stream(s) not reachable by a name of their own");
        streams.errors.push(invalid(what));
    }
    let storages = streams.ole.storage_count();
    if storages > 0 {
        let what = format!("{storages} storage(s), which a Jump List has none of");
        streams.errors.push(invalid(what));
    }

    // Read first, so that no other stream can use up its share of the file.
    let dest_list = if has_dest_list {
        streams.dest_list(!numbered.is_empty() || !odd.is_empty())
    } else {
        // Windows leaves files with no stream at all; beside streams it is damage.
        if !numbered.is_empty() || !odd.is_empty() {
            streams.errors.push(invalid("no DestList stream".into()));
        }
        None
    };

    let mut entries = Vec::new();
    let mut taken = HashSet::new();
    for dest in dest_list.into_iter().flat_map(|list| list.entries) {
        let number = dest.entry_number;
        let (stream, link, no_link) = if !taken.insert(number) {
            let what = format!("DestList entry number {number} is repeated");
            streams.errors.push(invalid(what));
            (None, None, Some(NoLink::Repeated))
        } else if let Some(name) = numbered.remove(&number) {
            match streams.link(&name) {
                Some(Ok(link)) => (Some(name), Some(link), None),
                Some(Err(error)) => {
                    streams.errors.push(error);
                    (Some(name), None, Some(NoLink::Unreadable))
                }
                None => (Some(name), None, Some(NoLink::OverBudget)),
            }
        } else {
            (None, None, Some(NoLink::NoStream))
        };
        entries.push(Ok(AutomaticEntry {
            dest: Some(dest),
            link,
            no_link,
            stream,
        }));
    }

    let orphan = |name: String, link| AutomaticEntry {
        dest: None,
        link: Some(link),
        no_link: None,
        stream: Some(name),
    };
    for name in numbered.into_values() {
        if entries.len() >= MAX_JUMPLIST_ENTRIES {
            streams.errors.push(too_many_entries());
            break;
        }
        let Some(link) = streams.link(&name) else {
            break;
        };
        entries.push(link.map(|link| orphan(name, link)));
    }
    // A stream of another name is reported, and kept if it holds a link all the same.
    for name in odd {
        if streams.errors.len() > MAX_JUMPLIST_ENTRIES || entries.len() >= MAX_JUMPLIST_ENTRIES {
            streams.errors.push(too_many_entries());
            break;
        }
        let what = format!("stream '{name}' is not named by an entry number");
        streams.errors.push(invalid(what));
        match streams.link(&name) {
            Some(Ok(link)) => entries.push(Ok(orphan(name, link))),
            Some(Err(error)) => streams.errors.push(error),
            None => break,
        }
    }

    let list = AutomaticDestinations {
        entries,
        dest_list_complete: streams.dest_list_complete,
        errors: streams.errors,
    };
    Ok((list, streams.ole))
}

/// The number a stream name stands for: lowercase hexadecimal with no leading zero.
fn entry_number(name: &str) -> Option<u32> {
    let number = u32::from_str_radix(name, 16).ok()?;
    (format!("{number:x}") == name).then_some(number)
}

struct Streams {
    ole: OleFile,
    /// The bytes still to be read. The streams of a sound file share no sector, so together
    /// they are smaller than it; a crafted one can point them all at the same chain.
    budget: u64,
    errors: Vec<ForensicError>,
    items: ItemBudget,
    /// The item budget is spent: no more links are read.
    full: bool,
    /// `DestList` was there and read in full.
    dest_list_complete: bool,
}

impl Streams {
    /// The stream's bytes, at most `max`. A chain shorter than the stream is reported.
    fn read(&mut self, name: &str, max: usize) -> ForensicResult<Vec<u8>> {
        let failed = |error: String| invalid(format!("stream '{name}': {error}"));
        let declared = self.ole.entry(name).map_or(0, |entry| entry.stream_size);
        let allocated = self
            .ole
            .stream_allocation(name)
            .map_err(|error| failed(error.to_string()))?;
        let size = declared.min(allocated);
        if size > max as u64 {
            return Err(failed(format!("{size} bytes, at most {max} are read")));
        }
        self.budget = self.budget.checked_sub(size).ok_or_else(|| {
            failed("not read: the streams are larger than the file, so sectors are shared".into())
        })?;
        let bytes = self
            .ole
            .read_stream(name)
            .map_err(|error| failed(error.to_string()))?;
        if (bytes.len() as u64) < declared {
            let what = format!("{} bytes of {declared} bytes are there", bytes.len());
            self.errors.push(failed(what));
        }
        Ok(bytes)
    }

    /// The stream's link. `None` once the item budget is spent, which is reported then.
    fn link(&mut self, name: &str) -> Option<ForensicResult<ShellLink>> {
        if self.full {
            return None;
        }
        let link = self.read_link(name);
        if let Ok(link) = &link
            && !self.items.take(link)
        {
            self.full = true;
            self.errors.push(too_many_items());
            return None;
        }
        Some(link)
    }

    fn read_link(&mut self, name: &str) -> ForensicResult<ShellLink> {
        let bytes = self.read(name, MAX_LNK_SIZE)?;
        let link =
            parse_link(&bytes).map_err(|error| invalid(format!("stream '{name}': {error}")))?;
        if has_trailing_data(&link, &bytes) {
            let hidden = bytes.len() - link.size;
            let what = format!("stream '{name}': {hidden} bytes after the link");
            self.errors.push(invalid(what));
        }
        Ok(link)
    }

    /// The `DestList`, reporting why it is missing or partial. An empty one is how a list with
    /// no items is stored, so it is only wrong beside other streams.
    fn dest_list(&mut self, has_others: bool) -> Option<DestList> {
        let bytes = self
            .read(DEST_LIST, MAX_JUMPLIST_SIZE)
            .map_err(|error| self.errors.push(error))
            .ok()?;
        if bytes.is_empty() && !has_others {
            return None;
        }
        let mut list = parse_destlist(&bytes)
            .map_err(|error| self.errors.push(error))
            .ok()?;
        self.dest_list_complete = list.error.is_none();
        self.errors.extend(list.error.take());
        Some(list)
    }
}

/// The most directory entries and storages a file may have before it is opened.
const MAX_DIRECTORY_ENTRIES: usize = 2 * MAX_JUMPLIST_ENTRIES;
const MAX_STORAGES: usize = 2;

/// A workaround for `frnsc_ole`: `OleFile::parse` builds the full path of every directory
/// entry, repeating the names of the storages above it, so nested storages make it use memory
/// with the square of the file's size. A Jump List has no storage: walk the directory first and
/// refuse a file with more than a couple. Whatever cannot be walked here, `OleFile::parse`
/// rejects. Remove this once frnsc-ole is fixed (tracked in the hub's `docs/backlog.md`).
fn check_directory(data: &[u8]) -> ForensicResult<()> {
    // Sector numbers from here up are markers, not sectors.
    const END_OF_CHAIN: u32 = 0xFFFF_FFFE;
    const LAST_SECTOR: u32 = 0xFFFF_FFF9;
    let Ok(header) = Header::parse(data) else {
        return Ok(());
    };
    let Some(mut sector) = header.first_directory_sector else {
        return Ok(());
    };
    let size = header.sector_size;
    let sectors = data.len() / size;
    let read = |sector: u32| {
        let start = (sector as usize).checked_add(1)?.checked_mul(size)?;
        data.get(start..start.checked_add(size)?)
    };
    let word = |bytes: &[u8], index: usize| {
        let bytes = bytes.get(index * 4..)?.first_chunk::<4>()?;
        Some(u32::from_le_bytes(*bytes))
    };

    // Where the FAT is: 109 places in the header, then the DIFAT chain.
    let in_header = data.get(76..512).unwrap_or_default();
    let mut fat: Vec<u32> = (0..109)
        .filter_map(|i| word(in_header, i))
        .filter(|&s| s <= LAST_SECTOR)
        .collect();
    let mut next = header.first_difat_sector;
    for _ in 0..sectors {
        let Some(difat) = next.and_then(read) else {
            break;
        };
        let links = size / 4 - 1;
        fat.extend(
            (0..links)
                .filter_map(|i| word(difat, i))
                .filter(|&s| s <= LAST_SECTOR),
        );
        next = word(difat, links).filter(|&s| s < END_OF_CHAIN);
        if fat.len() > sectors {
            break;
        }
    }

    let (mut entries, mut storages) = (0, 0);
    for _ in 0..sectors {
        let Some(directory) = read(sector) else {
            break;
        };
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
        let per_sector = size / 4;
        let link = fat
            .get(sector as usize / per_sector)
            .and_then(|&s| read(s))
            .and_then(|table| word(table, sector as usize % per_sector));
        match link {
            Some(link) if link < END_OF_CHAIN => sector = link,
            _ => break,
        }
    }
    Ok(())
}
