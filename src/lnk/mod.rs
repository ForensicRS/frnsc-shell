//! Shell links (`.lnk`), as [MS-SHLLINK] lays them out: a header, then the structures its
//! flags announce, in order. A valid header is required; past it, a broken structure keeps
//! what was read and is reported in [ShellLink::errors].

mod extra;
mod header;
mod linkinfo;
mod strings;
mod target;

use forensic_rs::err::ErrorKind;
use forensic_rs::prelude::*;

use crate::idlist::{IdList, parse_id_list};

pub use extra::{ExtraData, MAX_EXTRA_BLOCKS, Tracker};
pub(crate) use header::LINK_CLSID;
pub use header::{LinkHeader, is_link_header};
pub use linkinfo::LinkInfo;
pub use strings::StringData;
pub use target::{LnkAnomaly, PathSource, has_trailing_data};

/// The largest link read.
pub const MAX_LNK_SIZE: usize = 16 * 1024 * 1024;

const HAS_LINK_TARGET_ID_LIST: u32 = 0x01;
const HAS_LINK_INFO: u32 = 0x02;

/// One decoded shell link.
#[derive(Debug)]
pub struct ShellLink {
    pub header: LinkHeader,
    /// The `LinkTargetIDList`.
    pub id_list: Option<IdList>,
    pub link_info: Option<LinkInfo>,
    pub strings: StringData,
    pub extra: ExtraData,
    /// Bytes the link used, from its first byte: up to the end of the terminal block, or of
    /// the last complete structure of a damaged link.
    pub size: usize,
    /// Whether the terminal block was reached, so that `size` is where the link ends.
    terminated: bool,
    single_byte: linkinfo::SingleByte,
    /// What could not be read: empty for a sound link.
    pub errors: Vec<ForensicError>,
}

impl ShellLink {
    /// Whether the terminal block was reached, so that [ShellLink::size] is where it ends.
    pub(crate) fn is_terminated(&self) -> bool {
        self.terminated
    }
}

/// Decodes the link at the start of `data`. An `Err` means there is no link to speak of: no
/// valid header, or more than [MAX_LNK_SIZE] bytes.
pub fn parse_link(data: &[u8]) -> ForensicResult<ShellLink> {
    if data.len() > MAX_LNK_SIZE {
        return Err(ForensicError::limit_exceeded(
            "LNK",
            LimitExceeded::MaterializedBytes {
                at: data.len() as u64,
                max: MAX_LNK_SIZE as u64,
            },
        ));
    }
    let mut link = ShellLink {
        header: header::parse(data)?,
        id_list: None,
        link_info: None,
        strings: StringData::default(),
        extra: ExtraData::default(),
        size: header::HEADER_SIZE,
        errors: Vec::new(),
        terminated: false,
        single_byte: Default::default(),
    };
    // Where a structure is cut, the ones after it cannot be found.
    if let Err(error) = read_structures(data, &mut link) {
        link.errors.push(error);
    }
    Ok(link)
}

/// Reads what follows the header, moving `link.size` past each complete structure. An `Err`
/// ends the walk; errors that leave the next structure findable are pushed to `link.errors`.
fn read_structures(data: &[u8], link: &mut ShellLink) -> ForensicResult<()> {
    let flags = link.header.flags;
    if flags & HAS_LINK_TARGET_ID_LIST != 0 {
        read_id_list(data, link)?;
    }
    if flags & HAS_LINK_INFO != 0 {
        let rest = data.get(link.size..).unwrap_or_default();
        let size = ByteReader::new(rest)
            .read_u32_le()
            .map_err(|_| cut(link.size, "LinkInfo", 4, rest.len()))? as usize;
        if size < 4 {
            return Err(corrupted(link.size, format!("LinkInfo size {size}")));
        }
        let info = rest.get(..size).unwrap_or(rest);
        let (parsed, single_byte) = linkinfo::parse(info, link.size, &mut link.errors);
        link.link_info = Some(parsed);
        link.single_byte = single_byte;
        if info.len() < size {
            return Err(cut(link.size, "LinkInfo", size, info.len()));
        }
        link.size += size;
    }
    strings::parse(data, flags, &mut link.size, &mut link.strings)?;
    extra::parse(data, &mut link.size, &mut link.extra, &mut link.errors)?;
    link.terminated = true;
    Ok(())
}

fn read_id_list(data: &[u8], link: &mut ShellLink) -> ForensicResult<()> {
    let at = link.size;
    let mut r = ByteReader::new(data.get(at..).unwrap_or_default());
    let left = r.remaining();
    let size = usize::from(
        r.read_u16_le()
            .map_err(|_| cut(at, "LinkTargetIDList", 2, left))?,
    );
    let rest = r.remaining_slice();
    let bytes = rest.get(..size).unwrap_or(rest);
    let list = parse_id_list(bytes);
    // The list keeps its own errors: they are summed up here. A limit stays one.
    if let Some(error) = &list.error {
        link.errors.push(match error.kind() {
            ErrorKind::LimitExceeded => error.clone().with_offset(at as u64),
            _ => corrupted(at, error.to_string()),
        });
    }
    let bad = list.items.iter().filter(|item| item.is_err()).count();
    if bad > 0 {
        link.errors
            .push(corrupted(at, format!("{bad} unreadable shell item(s)")));
    }
    if list.error.is_none() && list.used < size {
        let hidden = size - list.used;
        link.errors.push(corrupted(
            at,
            format!("{hidden} bytes after the ID list terminator"),
        ));
    }
    link.id_list = Some(list);
    if bytes.len() < size {
        return Err(cut(at, "LinkTargetIDList", size, bytes.len()));
    }
    link.size += 2 + size;
    Ok(())
}

fn cut(at: usize, what: &str, size: usize, left: usize) -> ForensicError {
    corrupted(at, format!("{what} of {size} bytes with {left} left"))
}

fn corrupted(position: usize, reason: String) -> ForensicError {
    ForensicError::format_corrupted("LNK", position as u64, reason.into())
}

/// Single-byte text, read as Latin-1: the file does not say its code page.
fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| char::from(b)).collect()
}
