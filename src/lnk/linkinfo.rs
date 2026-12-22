//! `LinkInfo` ([MS-SHLLINK] 2.3): the volume or share the target was on. Every offset is from
//! the start of the structure that holds it and stays within that structure's size.

use forensic_rs::prelude::*;

use super::{corrupted, latin1};

const VOLUME_ID_AND_LOCAL_BASE_PATH: u32 = 0x1;
const NETWORK_LINK_AND_PATH_SUFFIX: u32 = 0x2;
/// From this header size on, the header has the two Unicode offsets.
const UNICODE_HEADER_SIZE: u32 = 0x24;
/// A label or net name offset past this one announces Unicode offsets.
const ANSI_ONLY_OFFSET: u32 = 0x14;
const VALID_DEVICE: u32 = 0x1;

/// Where the target was. Of a string stored both as single bytes and as Unicode, the Unicode
/// one is kept.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkInfo {
    /// `DRIVE_*` of `GetDriveType`: 2 removable, 3 fixed, 4 remote, 5 CD-ROM.
    pub drive_type: Option<u32>,
    pub volume_serial: Option<u32>,
    pub volume_label: Option<String>,
    pub local_base_path: Option<String>,
    pub common_path_suffix: Option<String>,
    /// The share, `\\\\server\\share`.
    pub net_name: Option<String>,
    /// The drive letter the share was mapped to.
    pub device_name: Option<String>,
}

/// Reads `data`, the whole structure (or what is left of a cut one), which starts `at` bytes
/// into the link. What cannot be read is left out and pushed to `errors`.
pub(super) fn parse(data: &[u8], at: usize, errors: &mut Vec<ForensicError>) -> LinkInfo {
    let mut info = LinkInfo::default();
    let mut reader = Reader { data, at, errors };
    let header_size = reader.u32(4).unwrap_or_default();
    let flags = reader.u32(8).unwrap_or_default();
    let unicode = header_size >= UNICODE_HEADER_SIZE;

    if flags & VOLUME_ID_AND_LOCAL_BASE_PATH != 0 {
        if let Some(offset) = reader.u32(12) {
            volume_id(&mut reader, offset, &mut info);
        }
        let wide = if unicode { reader.u32(28) } else { None };
        let narrow = reader.u32(16);
        info.local_base_path = reader.string(narrow, wide);
    }
    if flags & NETWORK_LINK_AND_PATH_SUFFIX != 0
        && let Some(offset) = reader.u32(20)
    {
        network_link(&mut reader, offset, &mut info);
    }
    let wide = if unicode { reader.u32(32) } else { None };
    let narrow = reader.u32(24);
    info.common_path_suffix = reader.string(narrow, wide);
    info
}

/// `VolumeID` (2.3.1).
fn volume_id(info: &mut Reader<'_, '_>, offset: u32, out: &mut LinkInfo) {
    let Some(mut volume) = info.nested(offset) else {
        return;
    };
    out.drive_type = volume.u32(4);
    out.volume_serial = volume.u32(8);
    out.volume_label = match volume.u32(12) {
        Some(ANSI_ONLY_OFFSET) => {
            let wide = volume.u32(16);
            volume.string(None, wide)
        }
        narrow => volume.string(narrow, None),
    };
}

/// `CommonNetworkRelativeLink` (2.3.2).
fn network_link(info: &mut Reader<'_, '_>, offset: u32, out: &mut LinkInfo) {
    let Some(mut network) = info.nested(offset) else {
        return;
    };
    let flags = network.u32(4).unwrap_or_default();
    let net = network.u32(8);
    let unicode = net.is_some_and(|offset| offset > ANSI_ONLY_OFFSET);
    let wide = if unicode { network.u32(20) } else { None };
    out.net_name = network.string(net, wide);
    if flags & VALID_DEVICE != 0 {
        let device = network.u32(12);
        let wide = if unicode { network.u32(24) } else { None };
        out.device_name = network.string(device, wide);
    }
}

/// One structure of the `LinkInfo`, collecting what fails to read.
struct Reader<'d, 'e> {
    data: &'d [u8],
    /// Where `data` starts in the link, for error positions.
    at: usize,
    errors: &'e mut Vec<ForensicError>,
}

impl<'d> Reader<'d, '_> {
    fn report<T>(&mut self, offset: usize, what: &str) -> Option<T> {
        let position = self.at.saturating_add(offset);
        self.errors
            .push(corrupted(position, format!("LinkInfo: {what}")));
        None
    }

    fn u32(&mut self, offset: usize) -> Option<u32> {
        match self.data.get(offset..).and_then(<[u8]>::first_chunk::<4>) {
            Some(bytes) => Some(u32::from_le_bytes(*bytes)),
            None => self.report(offset, "field past the end"),
        }
    }

    /// The structure at `offset`, cut to the size it starts with.
    fn nested(&mut self, offset: u32) -> Option<Reader<'d, '_>> {
        let offset = offset as usize;
        let Some(data) = self.data.get(offset..).filter(|d| !d.is_empty()) else {
            return self.report(offset, "structure offset past the end");
        };
        let size = data
            .first_chunk::<4>()
            .map(|bytes| u32::from_le_bytes(*bytes) as usize);
        let data = match size.and_then(|size| data.get(..size)) {
            Some(whole) => whole,
            None => {
                let _: Option<()> = self.report(offset, "structure size past the end");
                data
            }
        };
        Some(Reader {
            data,
            at: self.at.saturating_add(offset),
            errors: self.errors,
        })
    }

    /// The Unicode string at `wide`, else the single-byte one at `narrow`. A zero or missing
    /// offset means no string.
    fn string(&mut self, narrow: Option<u32>, wide: Option<u32>) -> Option<String> {
        if let Some(offset) = wide.filter(|&o| o != 0) {
            let mut units = self.data.get(offset as usize..).unwrap_or_default();
            let mut text = Vec::new();
            while let Some((unit, rest)) = units.split_first_chunk::<2>() {
                if *unit == [0, 0] {
                    return Some(String::from_utf16_lossy(&text));
                }
                text.push(u16::from_le_bytes(*unit));
                units = rest;
            }
            let _: Option<()> = self.report(offset as usize, "unterminated Unicode string");
        }
        let offset = narrow.filter(|&o| o != 0)? as usize;
        let rest = self.data.get(offset..).unwrap_or_default();
        match rest.iter().position(|&b| b == 0) {
            Some(end) => Some(latin1(&rest[..end])),
            None => self.report(offset, "unterminated string"),
        }
    }
}
