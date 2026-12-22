mod common;

use common::*;
use forensic_rs::prelude::*;
use frnsc_shell::{MAX_LNK_SIZE, ShellLink, is_link_header, parse_link};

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

#[test]
fn bad_linkinfo_offsets_are_errors_and_keep_the_strings() {
    let info = LinkInfoBuilder {
        network: Some(network_link(
            r"\\srv\share",
            Some("Z:"),
            Some((r"\\srv\share", "Z:")),
        )),
        unicode: Some((r"C:\x", "")),
        ..link_info()
    }
    .build();
    // Every u32 in turn made huge: no panic, and what follows the structure is still read.
    for at in (4..info.len() - 3).step_by(4) {
        let mut bad = info.clone();
        bad[at..at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        let data = LinkBuilder {
            link_info: Some(bad),
            name: Some("after"),
            ..Default::default()
        }
        .build();
        let link = parse_link(&data).unwrap();
        assert_eq!(link.strings.name.as_deref(), Some("after"), "at {at}");
    }
    let mut bad = info;
    bad[16..20].copy_from_slice(&u32::MAX.to_le_bytes()); // LocalBasePathOffset
    bad[28..32].copy_from_slice(&0u32.to_le_bytes()); // and no Unicode one
    let link = with_info(bad);
    assert_eq!(link.errors.len(), 1, "{:?}", link.errors);
    let info = link.link_info.unwrap();
    assert_eq!(info.local_base_path, None);
    assert_eq!(info.volume_label.as_deref(), Some("DATA"));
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
