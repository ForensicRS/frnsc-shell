mod common;

use common::*;
use forensic_rs::err::ErrorKind;
use forensic_rs::prelude::*;
use frnsc_shell::{
    LinkInfo, LnkAnomaly, MAX_EXTRA_BLOCKS, MAX_LNK_SIZE, PathSource, ShellLink, Tracker,
    has_trailing_data, is_link_header, parse_link,
};

/// 2008-09-12 20:27:17 UTC as a FILETIME.
const SEPTEMBER_2008: u64 = (1_221_251_237 + 11_644_473_600) * 10_000_000;

fn link_info() -> LinkInfoBuilder {
    LinkInfoBuilder {
        volume: Some(volume_id(3, 0x307A_8A81, "DATA", false)),
        local_base_path: Some(r"C:\test\a.txt"),
        ..Default::default()
    }
}

/// A link to `C:\test\a.txt` with every structure of this reader.
fn full() -> LinkBuilder {
    LinkBuilder {
        times: [SEPTEMBER_2008, SEPTEMBER_2008 + 1, SEPTEMBER_2008 + 2],
        file_size: 42,
        icon_index: -3,
        show_command: 7,
        hotkey: 0x0641,
        id_list: Some(vec![
            my_computer(),
            volume(r"C:\"),
            directory("test", "test", 0, 0, 0),
            file_item("a.txt", "a.txt"),
        ]),
        link_info: Some(link_info().build()),
        name: Some("a text file"),
        relative_path: Some(r".\a.txt"),
        working_dir: Some(r"C:\test"),
        arguments: Some("/n"),
        icon_location: Some(r"%SystemRoot%\shell32.dll"),
        ..Default::default()
    }
}

fn with_info(info: Vec<u8>) -> ShellLink {
    let data = LinkBuilder {
        link_info: Some(info),
        ..Default::default()
    }
    .build();
    parse_link(&data).unwrap()
}

#[test]
fn reads_a_link_to_a_local_file() {
    let data = full().build();
    let link = parse_link(&data).unwrap();
    assert!(link.errors.is_empty(), "{:?}", link.errors);
    assert_eq!(link.size, data.len());

    let header = &link.header;
    assert_eq!(header.flags, 0xFF);
    assert_eq!(header.attributes, 0x20);
    let time = |t| Some(ForensicTimestamp::from_win_filetime(t));
    assert_eq!(header.created, time(SEPTEMBER_2008));
    assert_eq!(header.accessed, time(SEPTEMBER_2008 + 1));
    assert_eq!(header.modified, time(SEPTEMBER_2008 + 2));
    assert_eq!(header.file_size, 42);
    assert_eq!(header.icon_index, -3);
    assert_eq!(header.show_command, 7);
    assert_eq!(header.hotkey, 0x0641);

    let id_list = link.id_list.as_ref().unwrap();
    assert_eq!(id_list.path().as_deref(), Some(r"C:\test\a.txt"));

    let info = link.link_info.as_ref().unwrap();
    assert_eq!(info.drive_type, Some(3));
    assert_eq!(info.volume_serial, Some(0x307A_8A81));
    assert_eq!(info.volume_label.as_deref(), Some("DATA"));
    assert_eq!(info.local_base_path.as_deref(), Some(r"C:\test\a.txt"));
    assert_eq!(info.common_path_suffix.as_deref(), Some(""));
    assert_eq!(info.net_name, None);
    assert_eq!(info.device_name, None);

    let strings = &link.strings;
    assert_eq!(strings.name.as_deref(), Some("a text file"));
    assert_eq!(strings.relative_path.as_deref(), Some(r".\a.txt"));
    assert_eq!(strings.working_dir.as_deref(), Some(r"C:\test"));
    assert_eq!(strings.arguments.as_deref(), Some("/n"));
    assert_eq!(
        strings.icon_location.as_deref(),
        Some(r"%SystemRoot%\shell32.dll")
    );
}

#[test]
fn absent_structures_are_absent() {
    let data = LinkBuilder::default().build();
    let link = parse_link(&data).unwrap();
    assert!(link.id_list.is_none() && link.link_info.is_none());
    assert_eq!(link.strings, Default::default());
    assert!(link.errors.is_empty());
    assert_eq!(link.size, 0x4C + 4);
}

#[test]
fn single_byte_strings_are_latin1() {
    let data = LinkBuilder {
        unicode: false,
        name: Some("caf\u{e9}"),
        arguments: Some(""),
        ..Default::default()
    }
    .build();
    let link = parse_link(&data).unwrap();
    assert_eq!(link.strings.name.as_deref(), Some("caf\u{e9}"));
    assert_eq!(link.strings.arguments.as_deref(), Some(""));
    assert_eq!(link.size, data.len());
}

#[test]
fn unicode_linkinfo_paths_win() {
    let link = with_info(
        LinkInfoBuilder {
            local_base_path: Some(r"C:\????"),
            suffix: "?",
            unicode: Some((r"C:\Отчёт.docx", "ё")),
            ..link_info()
        }
        .build(),
    );
    assert!(link.errors.is_empty(), "{:?}", link.errors);
    let info = link.link_info.unwrap();
    assert_eq!(info.local_base_path.as_deref(), Some(r"C:\Отчёт.docx"));
    assert_eq!(info.common_path_suffix.as_deref(), Some("ё"));
}

#[test]
fn unicode_volume_label_and_network_names() {
    let link = with_info(
        LinkInfoBuilder {
            volume: Some(volume_id(2, 1, "Диск", true)),
            local_base_path: Some(r"C:\x"),
            network: Some(network_link(
                r"\\srv\?",
                Some("Z:"),
                Some((r"\\srv\общий", "Y:")),
            )),
            ..Default::default()
        }
        .build(),
    );
    assert!(link.errors.is_empty(), "{:?}", link.errors);
    let info = link.link_info.unwrap();
    assert_eq!(info.volume_label.as_deref(), Some("Диск"));
    assert_eq!(info.net_name.as_deref(), Some(r"\\srv\общий"));
    assert_eq!(info.device_name.as_deref(), Some("Y:"));
}

#[test]
fn network_link_target() {
    let link = with_info(
        LinkInfoBuilder {
            network: Some(network_link(r"\\srv\share", Some("Z:"), None)),
            suffix: r"a\b.txt",
            ..Default::default()
        }
        .build(),
    );
    assert!(link.errors.is_empty(), "{:?}", link.errors);
    let info = link.link_info.unwrap();
    assert_eq!(info.net_name.as_deref(), Some(r"\\srv\share"));
    assert_eq!(info.device_name.as_deref(), Some("Z:"));
    assert_eq!(info.common_path_suffix.as_deref(), Some(r"a\b.txt"));
    assert_eq!(info.local_base_path, None);
    assert_eq!(info.drive_type, None);
}

#[test]
fn zero_filetimes_are_absent() {
    let header = parse_link(&LinkBuilder::default().build()).unwrap().header;
    assert_eq!(
        (header.created, header.accessed, header.modified),
        (None, None, None)
    );
}

#[test]
fn not_a_link_is_an_error() {
    let data = full().build();
    assert!(is_link_header(&data) && is_link_header(&data[..64]));
    let mut wrong_clsid = data.clone();
    wrong_clsid[4] = 2;
    let mut wrong_size = data.clone();
    wrong_size[0] = 0x4D;
    for bad in [&wrong_clsid[..], &wrong_size, &data[..75], &[]] {
        assert!(parse_link(bad).is_err(), "{} bytes", bad.len());
    }
    assert!(!is_link_header(&wrong_clsid) && !is_link_header(&wrong_size));
    assert!(!is_link_header(&data[..19]));
}

#[test]
fn over_the_limit_is_an_error_naming_it() {
    let mut data = LinkBuilder::default().build();
    data.resize(MAX_LNK_SIZE, 0);
    assert!(parse_link(&data).is_ok());
    data.push(0);
    let error = parse_link(&data).unwrap_err();
    assert!(error.limit().is_some(), "{error}");
}

#[test]
fn truncation_at_every_length_never_panics() {
    let data = full().build();
    let whole = parse_link(&data).unwrap();
    for n in 76..data.len() {
        let link = parse_link(&data[..n]).unwrap();
        assert!(!link.errors.is_empty(), "no error at {n}");
        assert_eq!(link.header, whole.header);
        assert!(link.size <= n, "size {} of {n}", link.size);
    }
}

#[test]
fn a_damaged_id_list_is_reported_and_the_rest_is_read() {
    let mut builder = full();
    builder.id_list = Some(vec![vec![5, 0, 0x31, 0, 0]]);
    let link = parse_link(&builder.build()).unwrap();
    assert_eq!(link.errors.len(), 1, "{:?}", link.errors);
    assert!(link.id_list.unwrap().items[0].is_err());
    assert_eq!(link.strings.working_dir.as_deref(), Some(r"C:\test"));

    // An item that overruns the list.
    builder.id_list = Some(vec![vec![200, 0, 0x31]]);
    let link = parse_link(&builder.build()).unwrap();
    assert_eq!(link.errors.len(), 1, "{:?}", link.errors);
    assert!(link.id_list.unwrap().error.is_some());
    assert!(link.link_info.is_some());
}

/// A `LinkInfo` with every offset field this reader follows.
fn every_offset(label_is_unicode: bool) -> Vec<u8> {
    LinkInfoBuilder {
        volume: Some(volume_id(3, 7, "DATA", label_is_unicode)),
        network: Some(network_link(
            r"\\srv\share",
            Some("Z:"),
            Some((r"\\srv\share", "Y:")),
        )),
        unicode: Some((r"C:\wide", "wide")),
        suffix: "narrow",
        ..link_info()
    }
    .build()
}

fn u32_at(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(data[at..at + 4].try_into().unwrap())
}

fn set_u32(data: &[u8], at: usize, value: u32) -> Vec<u8> {
    let mut data = data.to_vec();
    data[at..at + 4].copy_from_slice(&value.to_le_bytes());
    data
}

#[test]
fn bad_linkinfo_offsets_are_errors_and_keep_the_strings() {
    let info = every_offset(false);
    let volume = u32_at(&info, 12) as usize;
    let network = u32_at(&info, 20) as usize;
    let fields = [12, 16, 20, 24, 28, 32, volume + 12]
        .into_iter()
        .chain([8, 12, 20, 24].map(|at| network + at));
    for at in fields {
        for value in [1, 4, 8, 0x0F, u32::MAX] {
            let data = LinkBuilder {
                link_info: Some(set_u32(&info, at, value)),
                name: Some("after"),
                ..Default::default()
            }
            .build();
            let link = parse_link(&data).unwrap();
            assert!(!link.errors.is_empty(), "{value:#x} at {at}");
            assert_eq!(link.strings.name.as_deref(), Some("after"), "at {at}");
        }
    }
}

/// The error is recorded and the field at `at` yields `expected`, not bytes of a header.
fn rejects(info: &[u8], at: usize, expected: &LinkInfo) {
    for value in [0, 4] {
        let link = with_info(set_u32(info, at, value));
        assert!(!link.errors.is_empty(), "{value} at {at}");
        assert_eq!(link.link_info.as_ref(), Some(expected), "{value} at {at}");
    }
}

#[test]
fn offsets_into_a_header_invent_nothing() {
    let info = every_offset(false);
    let volume = u32_at(&info, 12) as usize;
    let network = u32_at(&info, 20) as usize;
    let whole = with_info(info.clone()).link_info.unwrap();

    let mut no_volume = whole.clone();
    no_volume.drive_type = None;
    no_volume.volume_serial = None;
    no_volume.volume_label = None;
    rejects(&info, 12, &no_volume);
    let mut no_network = whole.clone();
    no_network.net_name = None;
    no_network.device_name = None;
    rejects(&info, 20, &no_network);
    // A bad single-byte offset is reported; the Unicode string is still the value.
    rejects(&info, 16, &whole);
    rejects(&info, 24, &whole);
    let mut no_label = whole.clone();
    no_label.volume_label = None;
    rejects(&info, volume + 12, &no_label);
    // Without a net name offset, nothing says the Unicode names exist.
    let mut narrow_device = whole.clone();
    narrow_device.net_name = None;
    narrow_device.device_name = Some("Z:".into());
    rejects(&info, network + 8, &narrow_device);
    rejects(&info, network + 12, &whole);

    let unicode = every_offset(true);
    let volume = u32_at(&unicode, 12) as usize;
    let mut no_label = with_info(unicode.clone()).link_info.unwrap();
    no_label.volume_label = None;
    rejects(&unicode, volume + 16, &no_label);
}

#[test]
fn a_bad_unicode_offset_is_reported_and_a_zero_one_falls_back() {
    let info = every_offset(false);
    let network = u32_at(&info, 20) as usize;
    for (at, path, suffix, net, device) in [
        (28, r"C:\test\a.txt", "wide", r"\\srv\share", "Y:"),
        (32, r"C:\wide", "narrow", r"\\srv\share", "Y:"),
        (network + 20, r"C:\wide", "wide", r"\\srv\share", "Y:"),
        (network + 24, r"C:\wide", "wide", r"\\srv\share", "Z:"),
    ] {
        for (value, errors) in [(0, 0), (4, 1)] {
            let link = with_info(set_u32(&info, at, value));
            assert_eq!(link.errors.len(), errors, "{value} at {at}");
            let read = link.link_info.unwrap();
            assert_eq!(read.local_base_path.as_deref(), Some(path));
            assert_eq!(read.common_path_suffix.as_deref(), Some(suffix));
            assert_eq!(read.net_name.as_deref(), Some(net));
            assert_eq!(read.device_name.as_deref(), Some(device));
        }
    }
}

#[test]
fn zero_offsets_under_set_flags_are_errors() {
    // Flags 3 and offsets 0 once read the header as a volume and a share.
    let mut info = vec![0; 0x1C];
    for (at, value) in [(0, 0x1C), (4, 0x1C), (8, 3)] {
        info = set_u32(&info, at, value);
    }
    let link = with_info(info);
    assert_eq!(link.link_info, Some(LinkInfo::default()));
    assert_eq!(link.errors.len(), 4, "{:?}", link.errors);
}

#[test]
fn undersized_declared_sizes_are_reported() {
    let info = link_info().build();
    let volume = u32_at(&info, 12) as usize;
    let network = LinkInfoBuilder {
        network: Some(network_link(r"\\srv\share", None, None)),
        ..Default::default()
    }
    .build();
    let network_size = u32_at(&network, 20) as usize;
    for (info, at, value) in [
        (&info, 4, 0),
        (&info, 4, 0x18),
        (&info, 4, 0x20),
        (&info, volume, 0x10),
        (&network, network_size, 0x13),
    ] {
        let link = with_info(set_u32(info, at, value));
        assert!(!link.errors.is_empty(), "{value:#x} at {at}");
    }
}

#[test]
fn linkinfo_strings_are_capped() {
    let longest: &'static str = "a".repeat(32767).leak();
    let longer: &'static str = "a".repeat(32768).leak();
    for (path, errors) in [(longest, 0), (longer, 1)] {
        let narrow = LinkInfoBuilder {
            local_base_path: Some(path),
            ..link_info()
        };
        let wide = LinkInfoBuilder {
            unicode: Some((path, "")),
            ..link_info()
        };
        for info in [narrow, wide] {
            let link = with_info(info.build());
            assert_eq!(link.errors.len(), errors, "{:?}", link.errors);
            assert!(link.errors.iter().all(is_limit), "{:?}", link.errors);
            let read = link.link_info.unwrap().local_base_path.unwrap();
            assert_eq!(read, longest);
        }
    }
}

fn is_limit(error: &ForensicError) -> bool {
    error.kind() == ErrorKind::LimitExceeded
}

/// Every string of the `LinkInfo` at the same bytes: they must not be kept once for each.
#[test]
fn linkinfo_strings_do_not_share_bytes() {
    let info = shared_strings(30_000);
    let size = info.len();
    let link = with_info(info);
    assert!(link.errors.iter().any(is_limit), "{:?}", link.errors);
    let kept = string_bytes(&link.link_info.unwrap());
    assert!((30_000..=size).contains(&kept), "{kept} of {size}");
}

#[test]
fn too_many_shell_items_are_a_limit() {
    let link = LinkBuilder {
        id_list: Some(vec![vec![3, 0, 0]; 300]),
        ..Default::default()
    };
    let link = parse_link(&link.build()).unwrap();
    assert!(link.errors.iter().any(is_limit), "{:?}", link.errors);
}

#[test]
fn bytes_hidden_after_the_id_list_terminator_are_reported() {
    let mut data = full().build();
    let size = u16::from_le_bytes([data[0x4C], data[0x4D]]);
    data[0x4C..0x4E].copy_from_slice(&(size + 6).to_le_bytes());
    let end = 0x4E + usize::from(size);
    data.splice(end..end, *b"hidden");
    let link = parse_link(&data).unwrap();
    assert_eq!(link.errors.len(), 1, "{:?}", link.errors);
    assert!(link.errors[0].to_string().contains("6 bytes"));
    assert_eq!(link.size, data.len());
    assert_eq!(link.strings.working_dir.as_deref(), Some(r"C:\test"));
}

#[test]
fn a_linkinfo_size_that_cannot_be_skipped_stops_the_walk() {
    for size in [0u32, 3, u32::MAX] {
        let mut info = link_info().build();
        info[0..4].copy_from_slice(&size.to_le_bytes());
        let data = LinkBuilder {
            link_info: Some(info),
            name: Some("lost"),
            ..Default::default()
        }
        .build();
        let link = parse_link(&data).unwrap();
        assert!(!link.errors.is_empty(), "size {size}");
        assert_eq!(link.strings.name, None, "size {size}");
        assert!(link.size <= data.len());
    }
}

const ENVIRONMENT: u32 = 0xA000_0001;
const CONSOLE: u32 = 0xA000_0002;
const DARWIN: u32 = 0xA000_0006;
const ICON_ENVIRONMENT: u32 = 0xA000_0007;
const SHIM: u32 = 0xA000_0008;
const KNOWN_FOLDER: u32 = 0xA000_000B;

fn with_extra(extra: Vec<Vec<u8>>) -> ShellLink {
    let data = LinkBuilder {
        extra,
        ..Default::default()
    }
    .build();
    parse_link(&data).unwrap()
}

/// A GUID, as stored, of the given version with the node `00 11 22 33 44 55`.
fn guid(version: u8, first: u8) -> [u8; 16] {
    [
        first,
        0,
        0,
        0,
        0,
        0,
        0,
        version << 4,
        0x80,
        0,
        0x00,
        0x11,
        0x22,
        0x33,
        0x44,
        0x55,
    ]
}

fn tracked(file: [u8; 16]) -> Tracker {
    let link = with_extra(vec![tracker(
        "desktop-1",
        [guid(4, 1), file, guid(4, 1), file],
    )]);
    assert!(link.errors.is_empty(), "{:?}", link.errors);
    link.extra.tracker.unwrap()
}

#[test]
fn tracker_and_mac() {
    let read = tracked(guid(1, 2));
    assert_eq!(read.machine_id, "desktop-1");
    assert_eq!(read.droid_volume, "00000001-0000-4000-8000-001122334455");
    assert_eq!(read.droid_file, "00000002-0000-1000-8000-001122334455");
    assert_eq!(read.birth_volume, read.droid_volume);
    assert_eq!(read.birth_file, read.droid_file);
    assert_eq!(read.mac_address().as_deref(), Some("00:11:22:33:44:55"));
    assert_eq!(tracked(guid(4, 2)).mac_address(), None);

    // A random node has the multicast bit: it is no card's address.
    let mut random = guid(1, 2);
    random[10] = 0x01;
    assert_eq!(tracked(random).mac_address(), None);
    // Version 1 is only defined for the RFC 4122 variant.
    let mut variant = guid(1, 2);
    variant[8] = 0xC0;
    assert_eq!(tracked(variant).mac_address(), None);
}

#[test]
fn environment_darwin_known_folder_and_unknown_blocks() {
    // {374DE290-123F-4565-9164-39C4925E467B}
    let mut known = vec![
        0x90, 0xE2, 0x4D, 0x37, 0x3F, 0x12, 0x65, 0x45, 0x91, 0x64, 0x39, 0xC4, 0x92, 0x5E, 0x46,
        0x7B,
    ];
    known.extend_from_slice(&0x14u32.to_le_bytes());
    let data = LinkBuilder {
        extra: vec![
            string_block(ENVIRONMENT, r"%windir%\?", r"%windir%\ё.exe"),
            string_block(ICON_ENVIRONMENT, r"%windir%\icon.dll", ""),
            string_block(DARWIN, "ansi", "product"),
            block(KNOWN_FOLDER, &known),
            block(SHIM, &[0; 0x80]),
            block(CONSOLE, &[0; 0xC4]),
        ],
        ..Default::default()
    }
    .build();
    let link = parse_link(&data).unwrap();
    assert!(link.errors.is_empty(), "{:?}", link.errors);
    assert_eq!(link.size, data.len());
    let extra = link.extra;
    assert_eq!(extra.environment.as_deref(), Some(r"%windir%\ё.exe"));
    assert_eq!(
        extra.icon_environment.as_deref(),
        Some(r"%windir%\icon.dll")
    );
    assert_eq!(extra.darwin.as_deref(), Some("product"));
    assert_eq!(
        extra.known_folder.as_deref(),
        Some("374DE290-123F-4565-9164-39C4925E467B")
    );
    assert_eq!(extra.other, [(SHIM, 0x88), (CONSOLE, 0xCC)]);
    assert_eq!(extra.tracker, None);
}

#[test]
fn undersized_and_oversized_blocks_are_reported_and_the_walk_goes_on() {
    let after = string_block(DARWIN, "after", "after");
    for (signature, minimum) in [
        (ENVIRONMENT, 0x314),
        (CONSOLE, 0xCC),
        (0xA000_0003, 0x60),
        (0xA000_0004, 0x0C),
        (0xA000_0005, 0x10),
        (ICON_ENVIRONMENT, 0x314),
        (SHIM, 0x88),
        (0xA000_0009, 0x0C),
        (KNOWN_FOLDER, 0x1C),
        (0xA000_000C, 0x0A),
    ] {
        let short = block(signature, &vec![b'A'; minimum - 9]);
        let link = with_extra(vec![short, after.clone()]);
        assert_eq!(link.errors.len(), 1, "{signature:#x}: {:?}", link.errors);
        assert_eq!(
            link.extra.darwin.as_deref(),
            Some("after"),
            "{signature:#x}"
        );
        let extra = link.extra;
        assert!(extra.environment.is_none() && extra.icon_environment.is_none());
        assert!(extra.tracker.is_none() && extra.known_folder.is_none());
    }
    // A fixed-size block with room to spare: read, but the surplus is reported.
    let mut long = string_block(ENVIRONMENT, "a", "b");
    long.extend_from_slice(b"hidden");
    let size = long.len() as u32;
    long[..4].copy_from_slice(&size.to_le_bytes());
    let link = with_extra(vec![long]);
    assert_eq!(link.errors.len(), 1, "{:?}", link.errors);
    assert_eq!(link.extra.environment.as_deref(), Some("b"));
}

#[test]
fn damaged_tracker_fields_and_repeated_blocks_are_reported() {
    let droids = [guid(1, 1); 4];
    for at in [8, 12] {
        let mut bad = tracker("host", droids);
        bad[at] = 1;
        let link = with_extra(vec![bad]);
        assert_eq!(link.errors.len(), 1, "{:?}", link.errors);
    }
    // No NUL in the fixed field: the bytes are what is stored.
    let link = with_extra(vec![tracker("0123456789abcdef", droids)]);
    assert_eq!(link.errors.len(), 1, "{:?}", link.errors);
    assert_eq!(link.extra.tracker.unwrap().machine_id, "0123456789abcdef");
    let link = with_extra(vec![block(ENVIRONMENT, &[b'A'; 780])]);
    assert_eq!(link.errors.len(), 2, "{:?}", link.errors);

    let link = with_extra(vec![tracker("first", droids), tracker("second", droids)]);
    assert_eq!(link.errors.len(), 1, "{:?}", link.errors);
    assert_eq!(link.extra.tracker.unwrap().machine_id, "first");
    assert_eq!(link.extra.other, [(0xA000_0003, 0x60)]);
}

#[test]
fn cut_blocks_and_a_missing_terminal_are_reported() {
    let base = LinkBuilder::default().build();
    let start = base.len() - 4;
    let darwin = string_block(DARWIN, "a", "b");
    // No terminal block at all, and a block cut short.
    for tail in [&[][..], &[0, 0], &darwin[..100], &darwin] {
        let data = [&base[..start], tail].concat();
        let link = parse_link(&data).unwrap();
        assert_eq!(link.errors.len(), 1, "{} bytes", tail.len());
        assert!(link.size <= data.len());
        assert!(!has_trailing_data(&link, &data));
    }
    // A size that cannot hold a signature.
    for size in [4u32, 7, u32::MAX] {
        let data = [&base[..start], &size.to_le_bytes(), &[0; 12]].concat();
        let link = parse_link(&data).unwrap();
        assert_eq!(link.errors.len(), 1, "size {size}");
        assert_eq!(link.size, start);
        assert!(link.extra.other.is_empty());
    }
}

#[test]
fn trailing_data() {
    let data = full().build();
    let link = parse_link(&data).unwrap();
    assert!(!has_trailing_data(&link, &data));
    // Any size below 4 ends the extra data.
    for terminal in 0..4u8 {
        let mut data = data.clone();
        let at = data.len() - 4;
        data[at] = terminal;
        data.push(0);
        let link = parse_link(&data).unwrap();
        assert!(link.errors.is_empty(), "{:?}", link.errors);
        assert_eq!(link.size, data.len() - 1);
        assert!(has_trailing_data(&link, &data));
        assert!(!link.anomalies().contains(&LnkAnomaly::TrailingData));
    }
}

#[test]
fn block_cap() {
    let link = with_extra(vec![block(SHIM, &[0; 0x80]); MAX_EXTRA_BLOCKS]);
    assert!(link.errors.is_empty(), "{:?}", link.errors);
    let link = with_extra(vec![block(SHIM, &[0; 0x80]); 300]);
    assert_eq!(link.errors.len(), 1, "{:?}", link.errors);
    assert!(link.errors[0].limit().is_some());
    assert!(link.errors[0].to_string().contains("256"));
    assert_eq!(link.extra.other.len(), MAX_EXTRA_BLOCKS);
}

#[test]
fn target_order() {
    let mut info = LinkInfoBuilder {
        volume: Some(volume_id(3, 1, "", false)),
        local_base_path: Some(r"C:\dir\"),
        network: Some(network_link(r"\\srv\share", None, None)),
        suffix: r"\a.txt",
        ..Default::default()
    };
    let mut builder = LinkBuilder {
        id_list: Some(vec![my_computer(), volume(r"C:\"), file_item("b", "b")]),
        relative_path: Some(r".\rel.txt"),
        extra: vec![string_block(ENVIRONMENT, "env", "env")],
        ..Default::default()
    };
    let target = |builder: &LinkBuilder, info: &LinkInfoBuilder| {
        let data = LinkBuilder {
            link_info: Some(info.build()),
            id_list: builder.id_list.clone(),
            extra: builder.extra.clone(),
            relative_path: builder.relative_path,
            ..Default::default()
        }
        .build();
        parse_link(&data).unwrap().target()
    };
    let is = |path: &str, source| Some((path.to_string(), source));

    assert_eq!(
        target(&builder, &info),
        is(r"C:\dir\a.txt", PathSource::LocalPath)
    );
    info.local_base_path = None;
    info.volume = None;
    assert_eq!(
        target(&builder, &info),
        is(r"\\srv\share\a.txt", PathSource::NetworkPath)
    );
    info.network = None;
    assert_eq!(target(&builder, &info), is(r"C:\b", PathSource::IdList));
    builder.id_list = None;
    assert_eq!(target(&builder, &info), is("env", PathSource::Environment));
    builder.extra.clear();
    assert_eq!(
        target(&builder, &info),
        is(r".\rel.txt", PathSource::RelativePath)
    );
    builder.relative_path = None;
    assert_eq!(target(&builder, &info), None);
}

fn anomalies(local: &'static str, items: Vec<Vec<u8>>) -> Vec<LnkAnomaly> {
    let data = LinkBuilder {
        id_list: Some(items),
        link_info: Some(
            LinkInfoBuilder {
                local_base_path: Some(local),
                ..link_info()
            }
            .build(),
        ),
        ..Default::default()
    }
    .build();
    parse_link(&data).unwrap().anomalies()
}

#[test]
fn target_mismatch_compares_long_and_short_names() {
    let items = || vec![volume(r"C:\"), file_item("PLANS~1.ZIP", "Plans.zip")];
    for same in [r"C:\x\PLANS~1.ZIP", r"C:\x\plans.ZIP", r"C:\x\Plans.zip\"] {
        assert_eq!(anomalies(same, items()), [], "{same}");
    }
    assert_eq!(
        anomalies(r"C:\x\other.exe", items()),
        [LnkAnomaly::TargetMismatch]
    );
    // Nothing to compare when the last item is not a file entry, or the list is cut.
    assert_eq!(anomalies(r"C:\x\other.exe", vec![volume(r"C:\")]), []);
    let mut cut = items();
    cut.push(vec![200, 0, 0x31]);
    assert_eq!(anomalies(r"C:\x\other.exe", cut), []);
}

#[test]
fn padded_arguments() {
    for (pad, count, found) in [(" ", 32, true), ("\n", 32, true), (" ", 31, false)] {
        let data = LinkBuilder {
            arguments: Some(format!("/c{}calc", pad.repeat(count)).leak()),
            ..Default::default()
        }
        .build();
        let found = found.then_some(LnkAnomaly::ArgumentsPadded);
        let read = parse_link(&data).unwrap().anomalies();
        assert_eq!(read, Vec::from_iter(found), "{pad:?} x {count}");
    }
}

#[test]
fn droid_changed() {
    let same = guid(1, 1);
    for at in 0..4 {
        let mut droids = [same; 4];
        droids[at] = guid(1, 9);
        let link = with_extra(vec![tracker("host", droids)]);
        assert_eq!(link.anomalies(), [LnkAnomaly::DroidChanged], "{at}");
    }
    assert_eq!(with_extra(vec![tracker("host", [same; 4])]).anomalies(), []);
}

#[test]
fn names_of_sources_and_anomalies() {
    use LnkAnomaly::*;
    use PathSource::*;
    assert_eq!(
        [
            LocalPath,
            NetworkPath,
            IdList,
            Environment,
            RelativePath,
            DestList
        ]
        .map(|s| s.as_str()),
        [
            "local_path",
            "network_path",
            "idlist",
            "environment",
            "relative_path",
            "destlist"
        ]
    );
    assert_eq!(
        [TrailingData, TargetMismatch, ArgumentsPadded, DroidChanged].map(|a| a.as_str()),
        [
            "trailing_data",
            "target_mismatch",
            "arguments_padded",
            "droid_changed"
        ]
    );
}

/// The anomalies of a link with this `LinkInfo` and a last file item named `long`.
fn mismatch(info: LinkInfoBuilder, long: &str) -> Vec<LnkAnomaly> {
    let data = LinkBuilder {
        id_list: Some(vec![volume(r"C:\"), file_item("A1B2~1.DOC", long)]),
        link_info: Some(info.build()),
        ..Default::default()
    }
    .build();
    let link = parse_link(&data).unwrap();
    assert!(link.errors.is_empty(), "{:?}", link.errors);
    link.anomalies()
}

fn local(path: &'static str) -> LinkInfoBuilder {
    LinkInfoBuilder {
        local_base_path: Some(path),
        ..link_info()
    }
}

#[test]
fn a_code_page_name_is_not_compared() {
    // "Отчёт.docx" in CP1251, each byte written as its Latin-1 character.
    let cp1251 = "C:\\x\\\u{ce}\u{f2}\u{f7}\u{b8}\u{f2}.docx";
    assert_eq!(mismatch(local(cp1251), "Отчёт.docx"), []);
    // In CP932 the second byte of "表" is that of a backslash.
    assert_eq!(mismatch(local("C:\\x\\\u{95}\\.txt"), "表.txt"), []);
    // The name from the suffix, under an ASCII base.
    let suffixed = LinkInfoBuilder {
        suffix: "\u{ce}.docx",
        ..local(r"C:\x")
    };
    assert_eq!(mismatch(suffixed, "О.docx"), []);
    // An ASCII name is comparable whatever the folders above it are written in.
    assert_eq!(
        mismatch(local("C:\\\u{ce}\\x\\other.exe"), "a.docx"),
        [LnkAnomaly::TargetMismatch]
    );
    let unicode = LinkInfoBuilder {
        unicode: Some((r"C:\x\Другой.docx", "")),
        ..local(r"C:\x\??????.docx")
    };
    assert_eq!(
        mismatch(unicode, "Отчёт.docx"),
        [LnkAnomaly::TargetMismatch]
    );
}

#[test]
fn a_cut_id_list_names_no_target() {
    let data = LinkBuilder {
        id_list: Some(vec![volume(r"C:\"), vec![200, 0, 0x31]]),
        relative_path: Some(r".\rel.txt"),
        ..Default::default()
    }
    .build();
    let target = parse_link(&data).unwrap().target();
    assert_eq!(
        target,
        Some((r".\rel.txt".to_string(), PathSource::RelativePath))
    );
}

#[test]
fn a_repeat_of_an_empty_block_is_reported() {
    for signature in [ENVIRONMENT, ICON_ENVIRONMENT, DARWIN] {
        let empty = string_block(signature, "", "");
        let link = with_extra(vec![empty, string_block(signature, "a", "b")]);
        assert_eq!(link.errors.len(), 1, "{signature:#x}: {:?}", link.errors);
        assert_eq!(link.extra.other, [(signature, 0x314)]);
        let extra = link.extra;
        assert!(extra.environment.is_none() && extra.icon_environment.is_none());
        assert!(extra.darwin.is_none());
    }
    // A block too small to decode is not the first one.
    let short = block(DARWIN, &[0; 8]);
    let link = with_extra(vec![short, string_block(DARWIN, "a", "b")]);
    assert_eq!(link.errors.len(), 1, "{:?}", link.errors);
    assert_eq!(link.extra.darwin.as_deref(), Some("b"));
}
