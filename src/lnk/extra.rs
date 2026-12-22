//! `ExtraData` ([MS-SHLLINK] 2.5): sized, signed blocks after the strings, ended by a size
//! below 4.

use forensic_rs::prelude::*;

use super::{corrupted, latin1};
use crate::item::guid_at;

/// The most extra data blocks read from one link.
pub const MAX_EXTRA_BLOCKS: usize = 256;

const ENVIRONMENT: u32 = 0xA000_0001;
const CONSOLE: u32 = 0xA000_0002;
const TRACKER: u32 = 0xA000_0003;
const CONSOLE_FE: u32 = 0xA000_0004;
const SPECIAL_FOLDER: u32 = 0xA000_0005;
const DARWIN: u32 = 0xA000_0006;
const ICON_ENVIRONMENT: u32 = 0xA000_0007;
const SHIM: u32 = 0xA000_0008;
const PROPERTY_STORE: u32 = 0xA000_0009;
const KNOWN_FOLDER: u32 = 0xA000_000B;
const VISTA_ID_LIST: u32 = 0xA000_000C;

/// The `Length` of a `TrackerDataBlock`.
const TRACKER_LENGTH: u32 = 0x58;
/// The single-byte string of a two-string block, then the Unicode one.
const ANSI_AT: std::ops::Range<usize> = 8..268;
const UNICODE_AT: std::ops::Range<usize> = 268..788;

/// The extra data of a link. Of a string stored both as single bytes and as Unicode, the
/// Unicode one is kept.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExtraData {
    pub tracker: Option<Tracker>,
    /// The target, with environment variables.
    pub environment: Option<String>,
    /// The icon, with environment variables.
    pub icon_environment: Option<String>,
    /// The Windows Installer application identifier.
    pub darwin: Option<String>,
    /// The GUID of the known folder the target is under.
    pub known_folder: Option<String>,
    /// The blocks of a type that is not decoded, and the repeats of one that is: signature and
    /// size.
    pub other: Vec<(u32, u32)>,
}

/// Where the Link Tracking service last knew the target.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Tracker {
    /// The NetBIOS name of the machine.
    pub machine_id: String,
    pub droid_volume: String,
    pub droid_file: String,
    pub birth_volume: String,
    pub birth_file: String,
}

impl Tracker {
    /// The network card address in the file droid, as `aa:bb:cc:dd:ee:ff`. Only a version 1
    /// GUID has one, and only if its node is not a random (multicast) one.
    pub fn mac_address(&self) -> Option<String> {
        let mut groups = self.droid_file.split('-').skip(2);
        let (version, variant, node) = (groups.next()?, groups.next()?, groups.next()?);
        let rfc_4122 = variant.starts_with(['8', '9', 'A', 'B']);
        if !version.starts_with('1') || !rfc_4122 || node.len() != 12 {
            return None;
        }
        if u8::from_str_radix(node.get(..2)?, 16).ok()? & 1 != 0 {
            return None;
        }
        let octets: Option<Vec<&str>> = (0..6).map(|i| node.get(2 * i..2 * i + 2)).collect();
        Some(octets?.join(":").to_ascii_lowercase())
    }
}

/// Reads the blocks from `data[*at..]`, moving `at` past each complete one and past the
/// terminal block. A block too small for its signature is skipped and pushed to `errors`; an
/// `Err` means the walk cannot go on.
pub(super) fn parse(
    data: &[u8],
    at: &mut usize,
    out: &mut ExtraData,
    errors: &mut Vec<ForensicError>,
) -> ForensicResult<()> {
    let mut blocks = 0;
    // The decoded types already read, whatever their strings held.
    let mut seen = Vec::new();
    loop {
        let rest = data.get(*at..).unwrap_or_default();
        let Some(&size) = rest.first_chunk::<4>() else {
            return Err(corrupted(*at, "no terminal extra data block".into()));
        };
        let size = u32::from_le_bytes(size);
        if size < 4 {
            *at += 4;
            return Ok(());
        }
        if blocks == MAX_EXTRA_BLOCKS {
            return Err(ForensicError::limit_exceeded(
                "LNK",
                LimitExceeded::EntriesPerContainer {
                    at: blocks as u64 + 1,
                    max: MAX_EXTRA_BLOCKS as u64,
                },
            ));
        }
        blocks += 1;
        let block = rest.get(..size as usize).filter(|block| block.len() >= 8);
        let Some(block) = block else {
            let what = format!("extra data block of {size} bytes with {} left", rest.len());
            return Err(corrupted(*at, what));
        };
        read_block(block, *at, out, &mut seen, errors);
        *at += block.len();
    }
}

/// Reads one whole block, at least its size and signature, which starts `at` bytes into the
/// link.
fn read_block(
    block: &[u8],
    at: usize,
    out: &mut ExtraData,
    seen: &mut Vec<u32>,
    errors: &mut Vec<ForensicError>,
) {
    let signature = block
        .get(4..8)
        .and_then(|bytes| bytes.first_chunk::<4>())
        .map_or(0, |&bytes| u32::from_le_bytes(bytes));
    let size = block.len();
    let mut report = |what: String| {
        errors.push(corrupted(
            at,
            format!("extra data block {signature:#010x}: {what}"),
        ));
    };
    // The size the specification gives, and whether it is the only one allowed.
    let (expected, fixed) = match signature {
        ENVIRONMENT | ICON_ENVIRONMENT | DARWIN => (UNICODE_AT.end, true),
        CONSOLE => (0xCC, true),
        TRACKER => (0x60, true),
        CONSOLE_FE => (0x0C, true),
        SPECIAL_FOLDER => (0x10, true),
        KNOWN_FOLDER => (0x1C, true),
        SHIM => (0x88, false),
        PROPERTY_STORE => (0x0C, false),
        VISTA_ID_LIST => (0x0A, false),
        _ => (8, false),
    };
    if size < expected {
        return report(format!("{size} bytes, at least {expected} expected"));
    }
    if fixed && size > expected {
        report(format!("{size} bytes, {expected} expected"));
    }
    let decoded = matches!(
        signature,
        ENVIRONMENT | ICON_ENVIRONMENT | DARWIN | KNOWN_FOLDER | TRACKER
    );
    if !decoded {
        return out.other.push((signature, size as u32));
    }
    if seen.contains(&signature) {
        report("repeated, the first one is kept".into());
        return out.other.push((signature, size as u32));
    }
    seen.push(signature);
    match signature {
        ENVIRONMENT => out.environment = strings(block, &mut report),
        ICON_ENVIRONMENT => out.icon_environment = strings(block, &mut report),
        DARWIN => out.darwin = strings(block, &mut report),
        KNOWN_FOLDER => out.known_folder = guid_at(block, 8).ok(),
        _ => out.tracker = tracker(block, &mut report),
    }
}

/// The Unicode string of a two-string block, else the single-byte one.
fn strings(block: &[u8], report: &mut impl FnMut(String)) -> Option<String> {
    let ansi = block.get(ANSI_AT).unwrap_or_default();
    let ansi = match ansi.iter().position(|&b| b == 0) {
        Some(end) => latin1(&ansi[..end]),
        None => {
            report("unterminated string".into());
            latin1(ansi)
        }
    };
    let (units, _) = block.get(UNICODE_AT).unwrap_or_default().as_chunks::<2>();
    let end = units.iter().position(|&unit| unit == [0, 0]);
    if end.is_none() {
        report("unterminated Unicode string".into());
    }
    let units = units.iter().take(end.unwrap_or(units.len()));
    let wide: Vec<u16> = units.map(|&unit| u16::from_le_bytes(unit)).collect();
    let wide = String::from_utf16_lossy(&wide);
    [wide, ansi].into_iter().find(|text| !text.is_empty())
}

/// `TrackerDataBlock` (2.5.10). `block` is at least 0x60 bytes.
fn tracker(block: &[u8], report: &mut impl FnMut(String)) -> Option<Tracker> {
    let mut r = ByteReader::new(block);
    r.skip(8).ok()?;
    let length = r.read_u32_le().ok()?;
    let version = r.read_u32_le().ok()?;
    if length != TRACKER_LENGTH || version != 0 {
        report(format!("length {length:#x}, version {version}"));
    }
    let machine = r.read_bytes(16).ok()?;
    let end = machine.iter().position(|&b| b == 0);
    if end.is_none() {
        report("unterminated machine id".into());
    }
    Some(Tracker {
        machine_id: latin1(&machine[..end.unwrap_or(machine.len())]),
        droid_volume: guid_at(block, 32).ok()?,
        droid_file: guid_at(block, 48).ok()?,
        birth_volume: guid_at(block, 64).ok()?,
        birth_file: guid_at(block, 80).ok()?,
    })
}
