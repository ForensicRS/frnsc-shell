//! `*.automaticDestinations-ms`: a compound file with a `DestList` stream and one link stream
//! per entry, named by the entry number in lowercase hexadecimal.

use std::collections::{BTreeMap, HashSet};
use std::io::Cursor;
use std::ops::ControlFlow;

use forensic_rs::prelude::*;
use frnsc_ole::OleFile;

use super::destlist::{DestEntry, DestList, parse_destlist};
use super::directory::walk_directory;
use super::{
    ARTIFACT, DEFAULT_MAX_STORAGES, ItemBudget, MAX_JUMPLIST_ENTRIES, MAX_JUMPLIST_SIZE, invalid,
    too_many_entries, too_many_items,
};
use crate::error::in_part;
use crate::lnk::{MAX_LNK_SIZE, ShellLink, has_trailing_data, parse_link};

pub(crate) const DEST_LIST: &str = "DestList";

/// One item of a Jump List: what `DestList` says of it, its link, or both.
#[derive(Debug)]
#[non_exhaustive]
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
#[non_exhaustive]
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
#[non_exhaustive]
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
    parse_automatic_with_max_storages(data, DEFAULT_MAX_STORAGES)
}

/// [parse_automatic] for a file with up to `max_storages` storages, instead of 2. A Jump List
/// has none, so one that does is damaged or was tampered with; its storages are reported in
/// [AutomaticDestinations::errors].
///
/// Raising the number costs memory. Every name is kept with the names of the storages above it,
/// so from 32 storages up a crafted file can take over a hundred times its size. The size and
/// entry limits stay.
pub fn parse_automatic_with_max_storages(
    data: Vec<u8>,
    max_storages: usize,
) -> ForensicResult<AutomaticDestinations> {
    parse_compound(data, max_storages).map(|(list, _)| list)
}

/// The only way a compound file is opened here: `OleFile::parse` behind the guards.
fn open_compound(data: Vec<u8>, max_storages: usize) -> ForensicResult<OleFile> {
    if data.len() > MAX_JUMPLIST_SIZE {
        return Err(ForensicError::limit_exceeded(
            ARTIFACT,
            LimitExceeded::MaterializedBytes {
                at: data.len() as u64,
                max: MAX_JUMPLIST_SIZE as u64,
            },
        ));
    }
    let len = data.len() as u64;
    walk_directory(&mut Cursor::new(&data[..]), len, max_storages, |_| {
        ControlFlow::Continue(())
    })?;
    OleFile::parse(data)
}

/// [parse_automatic], and the compound file it read, for its streams.
pub(crate) fn parse_compound(
    data: Vec<u8>,
    max_storages: usize,
) -> ForensicResult<(AutomaticDestinations, OleFile)> {
    let budget = data.len() as u64;
    let mut streams = Streams {
        ole: open_compound(data, max_storages)?,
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
pub(crate) fn entry_number(name: &str) -> Option<u32> {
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
            let limit = LimitExceeded::MaterializedBytes {
                at: size,
                max: max as u64,
            };
            let error = ForensicError::limit_exceeded(ARTIFACT, limit);
            return Err(in_part(error, &format!("stream '{name}'")));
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
