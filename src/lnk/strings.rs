//! `StringData` ([MS-SHLLINK] 2.4): up to five counted strings, each announced by a flag.

use forensic_rs::prelude::*;

use super::{cut, latin1};

const HAS_NAME: u32 = 0x04;
const HAS_RELATIVE_PATH: u32 = 0x08;
const HAS_WORKING_DIR: u32 = 0x10;
const HAS_ARGUMENTS: u32 = 0x20;
const HAS_ICON_LOCATION: u32 = 0x40;
const IS_UNICODE: u32 = 0x80;

/// The strings of a link, as stored.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct StringData {
    /// The description shown to the user.
    pub name: Option<String>,
    /// The target relative to the link.
    pub relative_path: Option<String>,
    pub working_dir: Option<String>,
    pub arguments: Option<String>,
    pub icon_location: Option<String>,
}

/// Reads the strings from `data[*at..]`, moving `at` past each one. A cut string ends the walk.
pub(super) fn parse(
    data: &[u8],
    flags: u32,
    at: &mut usize,
    out: &mut StringData,
) -> ForensicResult<()> {
    let width = if flags & IS_UNICODE != 0 { 2 } else { 1 };
    for (flag, what, string) in [
        (HAS_NAME, "NAME_STRING", &mut out.name),
        (HAS_RELATIVE_PATH, "RELATIVE_PATH", &mut out.relative_path),
        (HAS_WORKING_DIR, "WORKING_DIR", &mut out.working_dir),
        (HAS_ARGUMENTS, "COMMAND_LINE_ARGUMENTS", &mut out.arguments),
        (HAS_ICON_LOCATION, "ICON_LOCATION", &mut out.icon_location),
    ] {
        if flags & flag == 0 {
            continue;
        }
        let mut r = ByteReader::new(data.get(*at..).unwrap_or_default());
        let left = r.remaining();
        let size = usize::from(r.read_u16_le().map_err(|_| cut(*at, what, 2, left))?) * width;
        let left = r.remaining();
        let bytes = r.read_bytes(size).map_err(|_| cut(*at, what, size, left))?;
        *string = Some(if width == 2 {
            ByteReader::new(bytes).read_utf16le_string(size)?
        } else {
            latin1(bytes)
        });
        *at += 2 + size;
    }
    Ok(())
}
