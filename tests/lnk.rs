mod common;

use common::*;
use forensic_rs::prelude::*;
use frnsc_shell::{LinkInfo, MAX_LNK_SIZE, ShellLink, is_link_header, parse_link};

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
    assert_eq!(link.size, 0x4C);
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

    let no_volume = LinkInfo {
        drive_type: None,
        volume_serial: None,
        volume_label: None,
        ..whole.clone()
    };
    rejects(&info, 12, &no_volume);
    let no_network = LinkInfo {
        net_name: None,
        device_name: None,
        ..whole.clone()
    };
    rejects(&info, 20, &no_network);
    // A bad single-byte offset is reported; the Unicode string is still the value.
    rejects(&info, 16, &whole);
    rejects(&info, 24, &whole);
    let no_label = LinkInfo {
        volume_label: None,
        ..whole.clone()
    };
    rejects(&info, volume + 12, &no_label);
    // Without a net name offset, nothing says the Unicode names exist.
    rejects(
        &info,
        network + 8,
        &LinkInfo {
            net_name: None,
            device_name: Some("Z:".into()),
            ..whole.clone()
        },
    );
    rejects(&info, network + 12, &whole);

    let unicode = every_offset(true);
    let volume = u32_at(&unicode, 12) as usize;
    let whole = with_info(unicode.clone()).link_info.unwrap();
    rejects(
        &unicode,
        volume + 16,
        &LinkInfo {
            volume_label: None,
            ..whole
        },
    );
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
            let read = link.link_info.unwrap().local_base_path.unwrap();
            assert_eq!(read, longest);
        }
    }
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
