#![allow(dead_code)]
//! Synthetic shell item and ID list builders.

/// A FAT date (low half) and time (high half).
pub fn fat(year: u32, month: u32, day: u32, hour: u32, minute: u32, second: u32) -> u32 {
    let date = ((year - 1980) << 9) | (month << 5) | day;
    let time = (hour << 11) | (minute << 5) | (second / 2);
    date | (time << 16)
}

pub fn with_size(mut item: Vec<u8>) -> Vec<u8> {
    let size = item.len() as u16;
    item[0..2].copy_from_slice(&size.to_le_bytes());
    item
}

pub fn utf16z(s: &str) -> Vec<u8> {
    s.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

pub fn my_computer() -> Vec<u8> {
    // {20D04FE0-3AEA-1069-A2D8-08002B30309D}
    let mut item = vec![0, 0, 0x1F, 0x50];
    item.extend_from_slice(&[
        0xE0, 0x4F, 0xD0, 0x20, 0xEA, 0x3A, 0x69, 0x10, 0xA2, 0xD8, 0x08, 0x00, 0x2B, 0x30, 0x30,
        0x9D,
    ]);
    with_size(item)
}

pub fn volume(letter: &str) -> Vec<u8> {
    let mut item = vec![0, 0, 0x2F];
    item.extend_from_slice(letter.as_bytes());
    item.resize(25, 0);
    with_size(item)
}

/// A `0x31` directory entry with a version 9 `0xbeef0004` extension.
pub fn directory(short: &str, long: &str, created: u32, accessed: u32, modified: u32) -> Vec<u8> {
    let mut item = vec![0, 0, 0x31, 0];
    item.extend_from_slice(&0u32.to_le_bytes());
    item.extend_from_slice(&modified.to_le_bytes());
    item.extend_from_slice(&0x10u16.to_le_bytes());
    item.extend_from_slice(short.as_bytes());
    item.push(0);
    if item.len() % 2 == 1 {
        item.push(0);
    }
    let ext_offset = item.len() as u16;
    let mut ext = Vec::new();
    ext.extend_from_slice(&[0, 0]);
    ext.extend_from_slice(&9u16.to_le_bytes());
    ext.extend_from_slice(&0xbeef_0004u32.to_le_bytes());
    ext.extend_from_slice(&created.to_le_bytes());
    ext.extend_from_slice(&accessed.to_le_bytes());
    ext.extend_from_slice(&0x2Eu16.to_le_bytes());
    ext.extend_from_slice(&0u16.to_le_bytes());
    ext.extend_from_slice(&((3u64 << 48) | 0x1234).to_le_bytes()); // MFT entry 0x1234, sequence 3
    ext.extend_from_slice(&0u64.to_le_bytes());
    ext.extend_from_slice(&0u16.to_le_bytes());
    ext.extend_from_slice(&0u32.to_le_bytes());
    ext.extend_from_slice(&0u32.to_le_bytes());
    ext.extend_from_slice(&utf16z(long));
    ext.extend_from_slice(&ext_offset.to_le_bytes());
    let ext_size = ext.len() as u16;
    ext[0..2].copy_from_slice(&ext_size.to_le_bytes());
    item.extend_from_slice(&ext);
    item.extend_from_slice(&[0, 0]);
    with_size(item)
}

pub fn share(location: &str) -> Vec<u8> {
    let mut item = vec![0, 0, 0xC3, 0x01, 0x00];
    item.extend_from_slice(location.as_bytes());
    item.push(0);
    item.extend_from_slice(&[0, 0]);
    with_size(item)
}

/// A folder inside a ZIP archive, with a junk class byte the way Windows leaves it.
pub fn archive_entry(name: &str, parent: &str) -> Vec<u8> {
    let mut item = vec![0u8; 0x24];
    item[2] = 0xB5;
    item[0x20..0x24].copy_from_slice(&[0x10, 0x00, 0x01, 0x00]);
    item.extend_from_slice(&utf16z("09/03/2025  00:34:18"));
    item.resize(0x54, 0);
    item.extend_from_slice(&(name.encode_utf16().count() as u32).to_le_bytes());
    item.extend_from_slice(&(parent.encode_utf16().count() as u32).to_le_bytes());
    item.extend_from_slice(&utf16z(name));
    item.extend_from_slice(&utf16z(parent));
    item.extend_from_slice(&[0, 0]);
    with_size(item)
}

/// A `0x32` file entry, otherwise like [directory].
pub fn file_item(short: &str, long: &str) -> Vec<u8> {
    let mut item = directory(short, long, 0, 0, 0);
    item[2] = 0x32;
    item
}

/// The items followed by the two-byte terminator.
pub fn id_list(items: &[Vec<u8>]) -> Vec<u8> {
    let mut data = items.concat();
    data.extend_from_slice(&[0, 0]);
    data
}
