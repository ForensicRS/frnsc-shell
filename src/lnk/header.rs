//! `ShellLinkHeader` ([MS-SHLLINK] 2.1).

use forensic_rs::prelude::*;

use super::corrupted;

pub(super) const HEADER_SIZE: usize = 0x4C;

/// `{00021401-0000-0000-C000-000000000046}`, as stored.
pub(crate) const LINK_CLSID: [u8; 16] = [
    0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];

/// The fixed header of a link. The times and size are the target's.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct LinkHeader {
    /// `LinkFlags`.
    pub flags: u32,
    /// `FileAttributesFlags`.
    pub attributes: u32,
    pub created: Option<ForensicTimestamp>,
    pub accessed: Option<ForensicTimestamp>,
    pub modified: Option<ForensicTimestamp>,
    /// The low 32 bits of the target's size.
    pub file_size: u32,
    pub icon_index: i32,
    pub show_command: u32,
    /// Virtual key (low byte) and modifiers (high byte).
    pub hotkey: u16,
}

/// Whether `data` starts as a link does: the header size and the link CLSID. Needs 20 bytes.
pub fn is_link_header(data: &[u8]) -> bool {
    data.get(..4) == Some(&(HEADER_SIZE as u32).to_le_bytes()[..])
        && data.get(4..20) == Some(&LINK_CLSID[..])
}

pub(super) fn parse(data: &[u8]) -> ForensicResult<LinkHeader> {
    if !is_link_header(data) || data.len() < HEADER_SIZE {
        return Err(corrupted(0, "no shell link header".into()));
    }
    let mut r = ByteReader::new(data);
    r.skip(20)?;
    Ok(LinkHeader {
        flags: r.read_u32_le()?,
        attributes: r.read_u32_le()?,
        created: filetime(r.read_u64_le()?),
        accessed: filetime(r.read_u64_le()?),
        modified: filetime(r.read_u64_le()?),
        file_size: r.read_u32_le()?,
        icon_index: r.read_i32_le()?,
        show_command: r.read_u32_le()?,
        hotkey: r.read_u16_le()?,
    })
}

/// Zero means the time is not set.
fn filetime(raw: u64) -> Option<ForensicTimestamp> {
    (raw != 0).then(|| ForensicTimestamp::from_win_filetime(raw))
}
