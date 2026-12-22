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
/// The header before the Unicode offsets, where no string or structure can start.
const HEADER_SIZE: u32 = 0x1C;
/// The fields of a `VolumeID`, without and with the Unicode label offset.
const VOLUME_HEADER_SIZE: u32 = 0x10;
const UNICODE_VOLUME_HEADER_SIZE: u32 = 0x14;
/// The fields of a `CommonNetworkRelativeLink`, without and with the Unicode name offsets.
const NETWORK_HEADER_SIZE: u32 = 0x14;
const UNICODE_NETWORK_HEADER_SIZE: u32 = 0x1C;
/// The most characters kept of one string, the longest path Windows takes. What all of them
/// take is bounded by [Budget].
const MAX_STRING: usize = 32_767;

/// Where the target was. Of a string stored both as single bytes and as Unicode, the Unicode
/// one is kept.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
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

/// Which halves of the paths had no Unicode copy, so that any non-ASCII byte in them is in a
/// code page the link does not name.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct SingleByte {
    pub(super) base: bool,
    pub(super) net: bool,
    pub(super) suffix: bool,
}

/// Reads `data`, the whole structure (or what is left of a cut one), which starts `at` bytes
/// into the link. What cannot be read is left out and pushed to `errors`.
pub(super) fn parse(
    data: &[u8],
    at: usize,
    errors: &mut Vec<ForensicError>,
) -> (LinkInfo, SingleByte) {
    let mut info = LinkInfo::default();
    let mut single_byte = SingleByte::default();
    let mut budget = Budget {
        total: data.len(),
        left: data.len(),
    };
    let mut reader = Reader {
        data,
        at,
        min: HEADER_SIZE,
        errors,
        budget: &mut budget,
    };
    let header_size = reader.u32(4).unwrap_or_default();
    if header_size == HEADER_SIZE || header_size >= UNICODE_HEADER_SIZE {
        reader.min = header_size;
    } else {
        let _: Option<()> = reader.report(4, "header size");
    }
    let flags = reader.u32(8).unwrap_or_default();
    let unicode = header_size >= UNICODE_HEADER_SIZE;

    if flags & VOLUME_ID_AND_LOCAL_BASE_PATH != 0 {
        if let Some(offset) = reader.u32(12) {
            volume_id(&mut reader, offset, &mut info);
        }
        let wide = if unicode { reader.u32(28) } else { None };
        let narrow = reader.u32(16);
        (info.local_base_path, single_byte.base) = reader.name(narrow, wide);
    }
    if flags & NETWORK_LINK_AND_PATH_SUFFIX != 0
        && let Some(offset) = reader.u32(20)
    {
        network_link(&mut reader, offset, &mut info, &mut single_byte);
    }
    let wide = if unicode { reader.u32(32) } else { None };
    let narrow = reader.u32(24);
    (info.common_path_suffix, single_byte.suffix) = reader.name(narrow, wide);
    (info, single_byte)
}

/// `VolumeID` (2.3.1).
fn volume_id(info: &mut Reader<'_, '_>, offset: u32, out: &mut LinkInfo) {
    let Some(mut volume) = info.nested(offset) else {
        return;
    };
    if volume.data.len() <= VOLUME_HEADER_SIZE as usize {
        let _: Option<()> = volume.report(0, "VolumeID size");
    }
    volume.min = VOLUME_HEADER_SIZE;
    out.drive_type = volume.u32(4);
    out.volume_serial = volume.u32(8);
    out.volume_label = match volume.u32(12) {
        Some(ANSI_ONLY_OFFSET) => {
            volume.min = UNICODE_VOLUME_HEADER_SIZE;
            let wide = volume.u32(16);
            if wide == Some(0) {
                let _: Option<()> = volume.report(16, "no Unicode label offset");
            }
            volume.string(None, wide)
        }
        narrow => volume.string(narrow, None),
    };
}

/// `CommonNetworkRelativeLink` (2.3.2).
fn network_link(
    info: &mut Reader<'_, '_>,
    offset: u32,
    out: &mut LinkInfo,
    single_byte: &mut SingleByte,
) {
    let Some(mut network) = info.nested(offset) else {
        return;
    };
    if network.data.len() < NETWORK_HEADER_SIZE as usize {
        let _: Option<()> = network.report(0, "network structure size");
    }
    let flags = network.u32(4).unwrap_or_default();
    let net = network.u32(8);
    let unicode = net.is_some_and(|offset| offset > ANSI_ONLY_OFFSET);
    network.min = if unicode {
        UNICODE_NETWORK_HEADER_SIZE
    } else {
        NETWORK_HEADER_SIZE
    };
    let wide = if unicode { network.u32(20) } else { None };
    (out.net_name, single_byte.net) = network.name(net, wide);
    if flags & VALID_DEVICE != 0 {
        let device = network.u32(12);
        let wide = if unicode { network.u32(24) } else { None };
        out.device_name = network.string(device, wide);
    }
}

/// The bytes the strings may still be read from. Those of a sound `LinkInfo` do not overlap, so
/// together they are no larger than it; a crafted one can point them all at the same bytes.
struct Budget {
    total: usize,
    left: usize,
}

/// One structure of the `LinkInfo`, collecting what fails to read.
struct Reader<'d, 'e> {
    data: &'d [u8],
    /// Where `data` starts in the link, for error positions.
    at: usize,
    /// The end of the structure's fields: nothing they point to starts before it.
    min: u32,
    errors: &'e mut Vec<ForensicError>,
    budget: &'e mut Budget,
}

impl<'d> Reader<'d, '_> {
    fn report<T>(&mut self, offset: usize, what: &str) -> Option<T> {
        let position = self.at.saturating_add(offset);
        self.errors
            .push(corrupted(position, format!("LinkInfo: {what}")));
        None
    }

    /// Reports a limit on the string at `offset`: `at` bytes where `max` are read.
    fn limit(&mut self, offset: usize, what: &'static str, at: usize, max: usize) {
        let limit = LimitExceeded::MaterializedBytes {
            at: at as u64,
            max: max as u64,
        };
        let position = self.at.saturating_add(offset);
        let error = ForensicError::limit_exceeded(what, limit);
        self.errors.push(error.with_offset(position as u64));
    }

    /// Takes the `size` bytes of the string at `offset` from the budget. `None`, and reported, if
    /// they are not left.
    fn spend(&mut self, offset: usize, size: usize) -> Option<()> {
        let Budget { total, left } = *self.budget;
        match left.checked_sub(size) {
            Some(left) => {
                self.budget.left = left;
                Some(())
            }
            None => {
                let what = "LinkInfo strings, which overlap";
                self.limit(offset, what, total - left + size, total);
                None
            }
        }
    }

    fn u32(&mut self, offset: usize) -> Option<u32> {
        match self.data.get(offset..).and_then(<[u8]>::first_chunk::<4>) {
            Some(bytes) => Some(u32::from_le_bytes(*bytes)),
            None => self.report(offset, "field past the end"),
        }
    }

    /// `offset` as an index, unless it points back into the structure's own fields.
    fn target(&mut self, offset: u32) -> Option<usize> {
        if offset < self.min {
            let what = format!("offset {offset:#x} inside the header");
            return self.report(0, &what);
        }
        Some(offset as usize)
    }

    /// The structure at `offset`, cut to the size it starts with.
    fn nested(&mut self, offset: u32) -> Option<Reader<'d, '_>> {
        let offset = self.target(offset)?;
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
            min: 0,
            errors: self.errors,
            budget: self.budget,
        })
    }

    /// The Unicode string at `wide`, else the single-byte one at `narrow`. Both are checked.
    /// `None` means a field that is not there or was already reported; a zero `wide` means no
    /// Unicode copy, while a zero `narrow` is an error: its field is mandatory where read.
    fn string(&mut self, narrow: Option<u32>, wide: Option<u32>) -> Option<String> {
        self.name(narrow, wide).0
    }

    /// [Self::string], and whether it is the single-byte one.
    fn name(&mut self, narrow: Option<u32>, wide: Option<u32>) -> (Option<String>, bool) {
        let narrow = narrow.and_then(|offset| self.narrow(offset));
        let wide = wide
            .filter(|&offset| offset != 0)
            .and_then(|offset| self.wide(offset));
        let single_byte = wide.is_none();
        (wide.or(narrow), single_byte)
    }

    fn narrow(&mut self, offset: u32) -> Option<String> {
        let offset = self.target(offset)?;
        let rest = self.data.get(offset..).unwrap_or_default();
        let end = rest.iter().take(MAX_STRING + 1).position(|&b| b == 0);
        self.text(offset, rest, end, "unterminated string")
            .map(latin1)
    }

    fn wide(&mut self, offset: u32) -> Option<String> {
        let offset = self.target(offset)?;
        let (units, _) = self.data.get(offset..).unwrap_or_default().as_chunks::<2>();
        let end = units.iter().take(MAX_STRING + 1).position(|&u| u == [0; 2]);
        let units = self.text(offset, units, end, "unterminated Unicode string")?;
        let units: Vec<u16> = units.iter().map(|&u| u16::from_le_bytes(u)).collect();
        Some(String::from_utf16_lossy(&units))
    }

    /// The characters of the string at `offset`: those of `rest` before its NUL, which is at
    /// `end` if there is one in reach.
    fn text<T>(
        &mut self,
        offset: usize,
        rest: &'d [T],
        end: Option<usize>,
        unterminated: &str,
    ) -> Option<&'d [T]> {
        let width = size_of::<T>();
        let (len, nul) = match end {
            Some(end) => (end, 1),
            None if rest.len() > MAX_STRING => {
                let what = "LinkInfo string, cut to 32767 characters";
                self.limit(offset, what, (MAX_STRING + 1) * width, MAX_STRING * width);
                (MAX_STRING, 0)
            }
            None => return self.report(offset, unterminated),
        };
        self.spend(offset, (len + nul) * width)?;
        rest.get(..len)
    }
}
