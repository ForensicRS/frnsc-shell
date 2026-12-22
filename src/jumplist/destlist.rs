//! The `DestList` stream, as the libyal dtformats "Jump lists format" document lays it out: a
//! 32-byte header, then one variable-sized entry after another.

use forensic_rs::prelude::*;

use super::{MAX_JUMPLIST_ENTRIES, invalid, too_many_entries};
use crate::item::guid_at;

const HEADER_SIZE: usize = 32;
/// Where the path size is in an entry of version 1, and of versions 3 and 4.
const PATH_SIZE_AT_V1: usize = 112;
const PATH_SIZE_AT_V3: usize = 128;
/// The bytes after the path of a version 3 or 4 entry.
const TAIL_V3: usize = 4;
/// The longest path kept, in UTF-16 units.
const MAX_PATH_UNITS: usize = 32_767;

/// One item of a Jump List.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DestEntry {
    /// Also the name, in lowercase hexadecimal, of the stream holding the entry's link.
    pub entry_number: u32,
    /// The time at offset 100, which the format document calls "last modification"; `None`
    /// when it is zero.
    pub last_access: Option<ForensicTimestamp>,
    pub pinned: bool,
    /// The number at offset 116 of a version 3 or 4 entry. The format document marks its
    /// meaning as uncertain. Version 1 has none.
    pub access_count: Option<u32>,
    /// The NetBIOS name of the machine.
    pub hostname: String,
    pub droid_volume: String,
    pub droid_file: String,
    pub birth_volume: String,
    pub birth_file: String,
    pub path: String,
}

/// A decoded `DestList` stream.
#[derive(Debug)]
pub struct DestList {
    pub version: u32,
    pub entries: Vec<DestEntry>,
    /// The first thing that could not be read as stored; `entries` holds what was read.
    pub error: Option<ForensicError>,
}

/// Decodes a `DestList` stream of version 1, 3 or 4. An `Err` means no entry can be read: a
/// short header or another version.
pub fn parse_destlist(data: &[u8]) -> ForensicResult<DestList> {
    let Some((header, mut rest)) = data.split_at_checked(HEADER_SIZE) else {
        return Err(invalid(format!("DestList of {} bytes", data.len())));
    };
    let mut r = ByteReader::new(header);
    let version = r.read_u32_le()?;
    let declared = r.read_u32_le()? as usize;
    if !matches!(version, 1 | 3 | 4) {
        return Err(invalid(format!("unsupported DestList version {version}")));
    }
    let mut list = DestList {
        version,
        entries: Vec::new(),
        error: None,
    };
    // The declared count bounds the walk; nothing is allocated from it.
    for index in 0..declared.min(MAX_JUMPLIST_ENTRIES) {
        let at = data.len() - rest.len();
        let mut problem = |what: &str| {
            let what = format!("DestList entry {index} of {declared} at offset {at}: {what}");
            list.error.get_or_insert_with(|| invalid(what));
        };
        let Some((entry, used)) = read_entry(rest, version, &mut problem)? else {
            problem("cut short");
            return Ok(list);
        };
        list.entries.push(entry);
        rest = rest.get(used..).unwrap_or_default();
    }
    if declared > MAX_JUMPLIST_ENTRIES {
        list.error.get_or_insert_with(too_many_entries);
    } else if !rest.is_empty() {
        let what = format!("DestList: {} bytes after the last entry", rest.len());
        list.error.get_or_insert_with(|| invalid(what));
    }
    Ok(list)
}

/// The entry at the start of `data` and the bytes it takes; `None` when `data` ends before
/// its path does.
fn read_entry(
    data: &[u8],
    version: u32,
    problem: &mut impl FnMut(&str),
) -> ForensicResult<Option<(DestEntry, usize)>> {
    let (path_size_at, tail) = if version == 1 {
        (PATH_SIZE_AT_V1, 0)
    } else {
        (PATH_SIZE_AT_V3, TAIL_V3)
    };
    let path_at = path_size_at + 2;
    let Some((fixed, rest)) = data.split_at_checked(path_at) else {
        return Ok(None);
    };
    let mut r = ByteReader::new(fixed);
    r.skip(72)?;
    let host = r.read_bytes(16)?;
    let entry_number = r.read_u32_le()?;
    r.skip(8)?;
    let time = r.read_u64_le()?;
    let pin = r.read_u32_le()?;
    let access_count = if version == 1 {
        None
    } else {
        r.skip(4)?;
        Some(r.read_u32_le()?)
    };
    let mut r = ByteReader::new(fixed);
    r.skip(path_size_at)?;
    let units = usize::from(r.read_u16_le()?);
    let Some(path) = rest.get(..units * 2) else {
        return Ok(None);
    };
    if units > MAX_PATH_UNITS {
        problem("path cut to 32767 characters");
    }
    let (path, _) = path.as_chunks::<2>();
    let path: Vec<u16> = path
        .iter()
        .take(MAX_PATH_UNITS)
        .map(|&unit| u16::from_le_bytes(unit))
        .collect();
    let mut used = path_at + units * 2 + tail;
    if used > data.len() {
        problem("cut after its path");
        used = data.len();
    }
    let host_end = host.iter().position(|&b| b == 0).unwrap_or(host.len());
    let entry = DestEntry {
        entry_number,
        last_access: (time != 0).then(|| ForensicTimestamp::from_win_filetime(time)),
        pinned: pin != u32::MAX,
        access_count,
        // Single-byte text, read as Latin-1.
        hostname: host[..host_end].iter().map(|&b| char::from(b)).collect(),
        droid_volume: guid_at(fixed, 8)?,
        droid_file: guid_at(fixed, 24)?,
        birth_volume: guid_at(fixed, 40)?,
        birth_file: guid_at(fixed, 56)?,
        // The path may hold unpaired surrogates.
        path: String::from_utf16_lossy(&path),
    };
    Ok(Some((entry, used)))
}
