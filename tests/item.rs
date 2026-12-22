mod common;

use common::*;
use frnsc_shell::{ShellItem, parse_shell_item};

#[test]
fn items_decode_by_class() {
    match parse_shell_item(&my_computer()).unwrap() {
        ShellItem::RootFolder { name, .. } => assert_eq!(name, Some("My Computer")),
        other => panic!("{other:?}"),
    }
    assert_eq!(parse_shell_item(&volume(r"C:\")).unwrap().name(), r"C:\");
    let ShellItem::File(dir) = parse_shell_item(&directory(
        "OTSTAT~1",
        "OT Station 3 internal VPN",
        fat(2025, 9, 3, 7, 10, 58),
        fat(2025, 9, 3, 7, 11, 50),
        fat(2025, 9, 3, 7, 11, 50),
    ))
    .unwrap() else {
        panic!("a file entry")
    };
    assert!(dir.is_directory);
    assert_eq!(dir.short_name, "OTSTAT~1");
    assert_eq!(dir.name(), "OT Station 3 internal VPN");
    let accessed = dir.accessed.unwrap();
    assert_eq!(
        (
            accessed.year(),
            accessed.month(),
            accessed.day(),
            accessed.hour(),
            accessed.minute(),
            accessed.second()
        ),
        (2025, 9, 3, 7, 11, 50)
    );
    assert_eq!((dir.mft_entry, dir.mft_sequence), (Some(0x1234), Some(3)));
    match parse_shell_item(&share(r"\\fileserver\projects")).unwrap() {
        ShellItem::Network(net) => assert_eq!(net.location, r"\\fileserver\projects"),
        other => panic!("{other:?}"),
    }
    match parse_shell_item(&archive_entry("OnePassword MasterPass", "a/")).unwrap() {
        ShellItem::ArchiveEntry(entry) => {
            assert_eq!(entry.name, "OnePassword MasterPass");
            assert_eq!(entry.parent_in_archive.as_deref(), Some("a/"));
            assert_eq!(entry.modified_text.as_deref(), Some("09/03/2025  00:34:18"));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_drive_under_a_namespace_root_is_a_volume() {
    let mut item = vec![0, 0, 0x1F, 0x00, 0x2F, 0x00];
    item.extend_from_slice(&0xF5A6_B710u32.to_le_bytes());
    item.extend_from_slice(&[0x29, 0x00, 0x2F]);
    item.extend_from_slice(b"D:\\\0");
    item.resize(0x30, 0);
    assert_eq!(
        parse_shell_item(&with_size(item)).unwrap(),
        ShellItem::Volume {
            name: r"D:\".into()
        }
    );
}

#[test]
fn malformed_items_are_errors_not_panics() {
    for data in [
        vec![],
        vec![0x02],
        vec![0x02, 0x00],
        vec![0x40, 0x00, 0x31, 0x00, 0x00],
        vec![0x14, 0x00, 0x1F, 0x50, 0xE0],
        vec![0x08, 0x00, 0x74, 0x00, 0x00, 0x00, 0x00, 0x00],
        vec![0x08, 0x00, 0x2F, b'C', b':', b'\\', b'x', b'y'],
        vec![0xFF; 64],
    ] {
        let _ = parse_shell_item(&data);
    }
    // A FAT date with month 0 is no time at all, not an error.
    let ShellItem::File(dir) = parse_shell_item(&directory("X", "X", 0x0000_0001, 0, 0)).unwrap()
    else {
        panic!("a file entry")
    };
    assert_eq!(
        (dir.created, dir.accessed, dir.modified),
        (None, None, None)
    );
}
