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

/// Single-byte text and its NUL.
fn latin1z(s: &str) -> Vec<u8> {
    s.chars().chain(['\0']).map(|c| c as u8).collect()
}

/// Appends `data` to `structure` and stores where it starts in the `u32` at `field`.
fn place(structure: &mut Vec<u8>, field: usize, data: &[u8]) {
    let at = structure.len() as u32;
    structure[field..field + 4].copy_from_slice(&at.to_le_bytes());
    structure.extend_from_slice(data);
}

fn set_size(mut structure: Vec<u8>) -> Vec<u8> {
    let size = structure.len() as u32;
    structure[0..4].copy_from_slice(&size.to_le_bytes());
    structure
}

/// A `VolumeID`; a `unicode` label is announced by the label offset `0x14`.
pub fn volume_id(drive_type: u32, serial: u32, label: &str, unicode: bool) -> Vec<u8> {
    let mut v = vec![0; if unicode { 20 } else { 16 }];
    v[4..8].copy_from_slice(&drive_type.to_le_bytes());
    v[8..12].copy_from_slice(&serial.to_le_bytes());
    if unicode {
        v[12..16].copy_from_slice(&0x14u32.to_le_bytes());
        place(&mut v, 16, &utf16z(label));
    } else {
        place(&mut v, 12, &latin1z(label));
    }
    set_size(v)
}

/// A `CommonNetworkRelativeLink`, with Unicode names too when `unicode` has them.
pub fn network_link(net: &str, device: Option<&str>, unicode: Option<(&str, &str)>) -> Vec<u8> {
    let mut n = vec![0; if unicode.is_some() { 28 } else { 20 }];
    let flags = 2 | u32::from(device.is_some()); // ValidNetType, ValidDevice
    n[4..8].copy_from_slice(&flags.to_le_bytes());
    n[16..20].copy_from_slice(&0x0002_0000u32.to_le_bytes()); // WNNC_NET_LANMAN
    place(&mut n, 8, &latin1z(net));
    if let Some(device) = device {
        place(&mut n, 12, &latin1z(device));
    }
    if let Some((net, device)) = unicode {
        place(&mut n, 20, &utf16z(net));
        place(&mut n, 24, &utf16z(device));
    }
    set_size(n)
}

#[derive(Default)]
pub struct LinkInfoBuilder {
    pub volume: Option<Vec<u8>>,
    pub local_base_path: Option<&'static str>,
    pub network: Option<Vec<u8>>,
    pub suffix: &'static str,
    /// Local base path and suffix, which makes the header `0x24` bytes.
    pub unicode: Option<(&'static str, &'static str)>,
}

impl LinkInfoBuilder {
    pub fn build(&self) -> Vec<u8> {
        let header = if self.unicode.is_some() { 0x24 } else { 0x1C };
        let mut info = vec![0; header];
        info[4..8].copy_from_slice(&(header as u32).to_le_bytes());
        let flags = u32::from(self.volume.is_some()) | u32::from(self.network.is_some()) << 1;
        info[8..12].copy_from_slice(&flags.to_le_bytes());
        if let Some(volume) = &self.volume {
            place(&mut info, 12, volume);
        }
        if let Some(path) = self.local_base_path {
            place(&mut info, 16, &latin1z(path));
        }
        if let Some(network) = &self.network {
            place(&mut info, 20, network);
        }
        place(&mut info, 24, &latin1z(self.suffix));
        if let Some((path, suffix)) = self.unicode {
            if self.local_base_path.is_some() {
                place(&mut info, 28, &utf16z(path));
            }
            place(&mut info, 32, &utf16z(suffix));
        }
        set_size(info)
    }
}

/// A shell link up to its `StringData`; the flags follow from what is set.
pub struct LinkBuilder {
    pub unicode: bool,
    pub attributes: u32,
    /// Creation, access and write FILETIMEs.
    pub times: [u64; 3],
    pub file_size: u32,
    pub icon_index: i32,
    pub show_command: u32,
    pub hotkey: u16,
    /// The items of the `LinkTargetIDList`.
    pub id_list: Option<Vec<Vec<u8>>>,
    pub link_info: Option<Vec<u8>>,
    pub name: Option<&'static str>,
    pub relative_path: Option<&'static str>,
    pub working_dir: Option<&'static str>,
    pub arguments: Option<&'static str>,
    pub icon_location: Option<&'static str>,
    /// Extra data blocks, written before the terminal block.
    pub extra: Vec<Vec<u8>>,
}

impl Default for LinkBuilder {
    fn default() -> Self {
        Self {
            unicode: true,
            attributes: 0x20,
            times: [0; 3],
            file_size: 0,
            icon_index: 0,
            show_command: 1,
            hotkey: 0,
            id_list: None,
            link_info: None,
            name: None,
            relative_path: None,
            working_dir: None,
            arguments: None,
            icon_location: None,
            extra: Vec::new(),
        }
    }
}

impl LinkBuilder {
    pub fn build(&self) -> Vec<u8> {
        let strings = [
            self.name,
            self.relative_path,
            self.working_dir,
            self.arguments,
            self.icon_location,
        ];
        let mut flags = u32::from(self.id_list.is_some())
            | u32::from(self.link_info.is_some()) << 1
            | u32::from(self.unicode) << 7;
        for (bit, string) in strings.iter().enumerate() {
            flags |= u32::from(string.is_some()) << (bit + 2);
        }
        let mut link = 0x4Cu32.to_le_bytes().to_vec();
        // {00021401-0000-0000-C000-000000000046}
        link.extend_from_slice(&[1, 0x14, 2, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46]);
        link.extend_from_slice(&flags.to_le_bytes());
        link.extend_from_slice(&self.attributes.to_le_bytes());
        for time in self.times {
            link.extend_from_slice(&time.to_le_bytes());
        }
        link.extend_from_slice(&self.file_size.to_le_bytes());
        link.extend_from_slice(&self.icon_index.to_le_bytes());
        link.extend_from_slice(&self.show_command.to_le_bytes());
        link.extend_from_slice(&self.hotkey.to_le_bytes());
        link.resize(0x4C, 0);
        if let Some(items) = &self.id_list {
            let list = id_list(items);
            link.extend_from_slice(&(list.len() as u16).to_le_bytes());
            link.extend_from_slice(&list);
        }
        if let Some(info) = &self.link_info {
            link.extend_from_slice(info);
        }
        for string in strings.into_iter().flatten() {
            let count = string.chars().count();
            if self.unicode {
                let text = utf16z(string);
                let units = text.len() / 2 - 1;
                link.extend_from_slice(&(units as u16).to_le_bytes());
                link.extend_from_slice(&text[..units * 2]);
            } else {
                link.extend_from_slice(&(count as u16).to_le_bytes());
                link.extend_from_slice(&latin1z(string)[..count]);
            }
        }
        link.extend(self.extra.concat());
        link.extend_from_slice(&[0; 4]); // TerminalBlock
        link
    }
}

/// An extra data block: its size, signature and body.
pub fn block(signature: u32, body: &[u8]) -> Vec<u8> {
    let mut block = (body.len() as u32 + 8).to_le_bytes().to_vec();
    block.extend_from_slice(&signature.to_le_bytes());
    block.extend_from_slice(body);
    block
}

/// The 260-byte and 520-byte strings of the environment, icon environment and Darwin blocks.
pub fn string_block(signature: u32, ansi: &str, unicode: &str) -> Vec<u8> {
    let mut body = latin1z(ansi);
    body.resize(260, 0);
    body.extend(utf16z(unicode));
    body.resize(780, 0);
    block(signature, &body)
}

/// A `TrackerDataBlock` with the droid and birth droid, each a volume and a file GUID.
pub fn tracker(machine: &str, droids: [[u8; 16]; 4]) -> Vec<u8> {
    let mut body = 0x58u32.to_le_bytes().to_vec();
    body.extend_from_slice(&[0; 4]); // Version
    body.extend_from_slice(machine.as_bytes());
    body.resize(24, 0);
    body.extend(droids.concat());
    block(0xA000_0003, &body)
}
