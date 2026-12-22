mod common;

use common::{Dest, LinkBuilder, cfb, destlist, dir_entry};
use forensic_rs::prelude::*;
use frnsc_shell::{
    AutomaticDestinations, AutomaticEntry, MAX_JUMPLIST_ENTRIES, MAX_JUMPLIST_SIZE,
    parse_automatic, parse_destlist,
};

const TIME: u64 = 133_000_000_000_000_000;

fn guid(n: u8) -> [u8; 16] {
    [n; 16]
}

fn guid_text(n: u8) -> String {
    let h = format!("{n:02X}");
    let g = |count| h.repeat(count);
    format!("{}-{}-{}-{}-{}", g(4), g(2), g(2), g(2), g(6))
}

fn link(name: &'static str) -> Vec<u8> {
    let link = LinkBuilder {
        name: Some(name),
        ..Default::default()
    };
    link.build()
}

fn numbered(entry_number: u32) -> Dest {
    Dest {
        entry_number,
        ..Default::default()
    }
}

fn entries(list: &AutomaticDestinations) -> Vec<&AutomaticEntry> {
    list.entries.iter().map(|e| e.as_ref().unwrap()).collect()
}

fn name_of(entry: &AutomaticEntry) -> Option<&str> {
    entry.link.as_ref()?.strings.name.as_deref()
}

fn said(errors: &[ForensicError], what: &str) -> bool {
    errors.iter().any(|e| e.to_string().contains(what))
}

fn parse(streams: &[(&str, &[u8])]) -> AutomaticDestinations {
    parse_automatic(cfb(streams)).unwrap()
}

#[test]
fn destlist_v1_and_v4() {
    for version in [1, 3, 4] {
        let data = destlist(
            version,
            &[
                Dest {
                    entry_number: 1,
                    last_access: TIME,
                    pin: 0xFFFF_FFFF,
                    access_count: 7,
                    hostname: "desktop-1",
                    droids: [guid(1), guid(2), guid(3), guid(4)],
                    path: r"C:\Users\a\ñandú.txt",
                },
                Dest {
                    entry_number: 26,
                    last_access: 0,
                    pin: 0,
                    access_count: 0,
                    hostname: "sixteen-chars-ok",
                    droids: [guid(5), guid(6), guid(7), guid(8)],
                    path: r"\\server\share",
                },
            ],
        );
        let list = parse_destlist(&data).unwrap();
        assert_eq!(list.version, version);
        assert!(list.error.is_none(), "{:?}", list.error);
        let [a, b] = &list.entries[..] else {
            panic!("{}", list.entries.len())
        };
        assert_eq!((a.entry_number, b.entry_number), (1, 26));
        assert_eq!(
            a.last_access,
            Some(ForensicTimestamp::from_win_filetime(TIME))
        );
        assert_eq!(b.last_access, None);
        assert!(!a.pinned && b.pinned);
        let counts = (version != 1).then_some((7, 0));
        assert_eq!(a.access_count, counts.map(|c| c.0));
        assert_eq!(b.access_count, counts.map(|c| c.1));
        assert_eq!(a.hostname, "desktop-1");
        assert_eq!(b.hostname, "sixteen-chars-ok");
        assert_eq!(a.droid_volume, guid_text(1));
        assert_eq!(a.droid_file, guid_text(2));
        assert_eq!(a.birth_volume, guid_text(3));
        assert_eq!(a.birth_file, guid_text(4));
        assert_eq!(b.droid_volume, guid_text(5));
        assert_eq!(b.birth_file, guid_text(8));
        assert_eq!(a.path, r"C:\Users\a\ñandú.txt");
        assert_eq!(b.path, r"\\server\share");
    }
}

#[test]
fn unknown_versions_keep_the_links() {
    for version in [2, 6] {
        let data = destlist(version, &[numbered(1)]);
        assert!(parse_destlist(&data).is_err());
        let list = parse(&[("DestList", &data), ("1", &link("a")), ("2", &link("b"))]);
        assert!(said(&list.errors, "version"), "{:?}", list.errors);
        let found = entries(&list);
        assert_eq!(found.len(), 2);
        assert!(found.iter().all(|e| e.dest.is_none() && e.link.is_some()));
    }
}

#[test]
fn orphans_and_missing() {
    let data = destlist(4, &[numbered(26), numbered(5)]);
    let list = parse(&[("DestList", &data), ("1a", &link("a")), ("2", &link("b"))]);
    assert!(list.errors.is_empty(), "{:?}", list.errors);
    let found = entries(&list);
    assert_eq!(found.len(), 3);
    assert_eq!(found[0].dest.as_ref().unwrap().entry_number, 26);
    assert_eq!(found[0].stream.as_deref(), Some("1a"));
    assert_eq!(name_of(found[0]), Some("a"));
    assert_eq!(found[1].dest.as_ref().unwrap().entry_number, 5);
    assert!(found[1].link.is_none() && found[1].stream.is_none());
    assert!(found[2].dest.is_none());
    assert_eq!(found[2].stream.as_deref(), Some("2"));
    assert_eq!(name_of(found[2]), Some("b"));
}

#[test]
fn orphan_streams_are_in_numeric_order() {
    let l = link("a");
    let list = parse(&[("DestList", &[]), ("10", &l), ("9", &l), ("a", &l)]);
    let names: Vec<_> = entries(&list).iter().map(|e| e.stream.clone()).collect();
    assert_eq!(names, ["9", "a", "10"].map(|n| Some(n.to_string())));
}

#[test]
fn large_link_streams_and_many_streams() {
    let long: &'static str = Box::leak("x".repeat(4000).into_boxed_str());
    let names: Vec<String> = (1..=300u32).map(|n| format!("{n:x}")).collect();
    let small = link("a");
    let big = link(long);
    assert!(big.len() >= 4096);
    let mut streams: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &small[..])).collect();
    streams[0].1 = &big;
    let dests: Vec<Dest> = (1..=300).map(numbered).collect();
    let data = destlist(4, &dests);
    streams.push(("DestList", &data));
    let list = parse(&streams);
    assert!(list.errors.is_empty(), "{:?}", list.errors);
    let found = entries(&list);
    assert_eq!(found.len(), 300);
    assert_eq!(name_of(found[0]), Some(long));
    assert!(found.iter().all(|e| e.dest.is_some() && e.link.is_some()));
}

#[test]
fn an_empty_destlist_is_an_error_only_beside_streams() {
    assert!(parse_destlist(&[]).is_err());
    let list = parse(&[("DestList", &[])]);
    assert!(list.errors.is_empty() && list.entries.is_empty());
    let list = parse(&[("DestList", &[]), ("1", &link("a"))]);
    assert!(!list.errors.is_empty());
    assert_eq!(entries(&list).len(), 1);
    let list = parse(&[("1", &link("a"))]);
    assert!(said(&list.errors, "no DestList"), "{:?}", list.errors);
    // Windows leaves compound files with no stream at all.
    let list = parse(&[]);
    assert!(
        list.errors.is_empty() && list.entries.is_empty(),
        "{:?}",
        list.errors
    );
}

#[test]
fn hostile_counts_and_sizes() {
    let good = destlist(4, &[numbered(1), numbered(2)]);

    let mut data = good.clone();
    data[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
    let list = parse_destlist(&data).unwrap();
    assert_eq!(list.entries.len(), 2);
    assert!(list.error.is_some());

    // Fewer declared than stored.
    let mut data = good.clone();
    data[4..8].copy_from_slice(&1u32.to_le_bytes());
    let list = parse_destlist(&data).unwrap();
    assert_eq!(list.entries.len(), 1);
    assert!(list.error.unwrap().to_string().contains("after the last"));

    // The second entry's path size runs past the end.
    let mut data = good.clone();
    let second = 32 + (good.len() - 32) / 2;
    data[second + 128..second + 130].copy_from_slice(&u16::MAX.to_le_bytes());
    let list = parse_destlist(&data).unwrap();
    assert_eq!(list.entries.len(), 1);
    assert!(list.error.is_some());
}

#[test]
fn truncation_at_every_length() {
    for version in [1, 4] {
        let data = destlist(version, &[numbered(1), numbered(2)]);
        let size = (data.len() - 32) / 2;
        for len in 0..data.len() {
            let Ok(list) = parse_destlist(&data[..len]) else {
                assert!(len < 32);
                continue;
            };
            assert!(list.error.is_some(), "length {len}");
            // Only the four bytes after a path can be missing from a kept entry.
            let tail = if version == 1 { 0 } else { 4 };
            assert_eq!(list.entries.len(), (len - 32 + tail) / size, "length {len}");
        }
    }
    let data = destlist(4, &[numbered(1)]);
    let file = cfb(&[("DestList", &data), ("1", &link("a"))]);
    for len in 0..file.len() {
        let _ = parse_automatic(file[..len].to_vec());
    }
}

#[test]
fn an_overlong_path_is_capped_and_reported() {
    let path: &'static str = Box::leak("p".repeat(40_000).into_boxed_str());
    let data = destlist(
        4,
        &[
            Dest {
                path,
                ..Default::default()
            },
            numbered(2),
        ],
    );
    let list = parse_destlist(&data).unwrap();
    assert_eq!(list.entries.len(), 2);
    assert_eq!(list.entries[0].path.len(), 32_767);
    assert!(list.error.is_some());
}

#[test]
fn more_entries_than_the_limit() {
    let dests: Vec<Dest> = (0..=MAX_JUMPLIST_ENTRIES as u32).map(numbered).collect();
    let list = parse_destlist(&destlist(1, &dests)).unwrap();
    assert_eq!(list.entries.len(), MAX_JUMPLIST_ENTRIES);
    assert!(list.error.is_some());
}

#[test]
fn a_duplicate_entry_number_is_reported() {
    let data = destlist(4, &[numbered(1), numbered(1)]);
    let list = parse(&[("DestList", &data), ("1", &link("a"))]);
    assert!(said(&list.errors, "repeated"), "{:?}", list.errors);
    let found = entries(&list);
    assert_eq!(found.len(), 2);
    assert!(found[0].link.is_some());
    assert!(found[1].dest.is_some() && found[1].link.is_none() && found[1].stream.is_none());
}

#[test]
fn odd_stream_names_are_reported_and_their_links_kept() {
    let data = destlist(4, &[numbered(1)]);
    let a = link("a");
    let list = parse(&[
        ("DestList", &data),
        ("01", &a),
        ("1A", &a),
        ("notes", b"hello"),
        ("100000000", &a),
    ]);
    for name in ["01", "1A", "notes", "100000000"] {
        assert!(
            said(&list.errors, &format!("'{name}'")),
            "{name}: {:?}",
            list.errors
        );
    }
    let found = entries(&list);
    assert_eq!(found.len(), 4);
    assert!(found[0].dest.is_some() && found[0].link.is_none());
    assert!(
        found[1..]
            .iter()
            .all(|e| e.dest.is_none() && e.link.is_some())
    );
}

#[test]
fn a_stream_that_is_not_a_link() {
    let data = destlist(4, &[numbered(1)]);
    let list = parse(&[("DestList", &data), ("1", b"junk"), ("2", b"junk")]);
    assert!(said(&list.errors, "stream '1'"), "{:?}", list.errors);
    let first = list.entries[0].as_ref().unwrap();
    assert!(first.dest.is_some() && first.link.is_none());
    assert_eq!(first.stream.as_deref(), Some("1"));
    let second = list.entries[1].as_ref().unwrap_err();
    assert!(second.to_string().contains("stream '2'"), "{second}");
}

#[test]
fn a_stream_that_cannot_be_read() {
    let data = destlist(4, &[numbered(1)]);
    let mut file = cfb(&[("DestList", &data), ("1", &link("a")), ("2", &link("b"))]);
    for name in ["1", "2"] {
        let at = dir_entry(&file, name);
        file[at + 116..at + 120].copy_from_slice(&0x0010_0000u32.to_le_bytes());
    }
    let list = parse_automatic(file).unwrap();
    assert!(said(&list.errors, "stream '1'"), "{:?}", list.errors);
    let first = list.entries[0].as_ref().unwrap();
    assert!(first.dest.is_some() && first.link.is_none());
    assert!(list.entries[1].is_err());
}

#[test]
fn an_unreadable_destlist_keeps_the_links() {
    let data = destlist(4, &[numbered(1)]);
    let mut file = cfb(&[("DestList", &data), ("1", &link("a"))]);
    let at = dir_entry(&file, "DestList");
    file[at + 116..at + 120].copy_from_slice(&0x0010_0000u32.to_le_bytes());
    let list = parse_automatic(file).unwrap();
    assert!(said(&list.errors, "DestList"), "{:?}", list.errors);
    assert!(entries(&list)[0].link.is_some());
}

#[test]
fn a_stream_longer_than_its_chain_or_its_link() {
    let mut file = cfb(&[("DestList", &[]), ("1", &link("a"))]);
    let at = dir_entry(&file, "1");
    file[at + 120..at + 128].copy_from_slice(&4000u64.to_le_bytes());
    let list = parse_automatic(file).unwrap();
    assert!(said(&list.errors, "of 4000 bytes"), "{:?}", list.errors);
    assert_eq!(name_of(entries(&list)[0]), Some("a"));

    let mut long = link("a");
    long.extend_from_slice(b"hidden");
    let data = destlist(4, &[numbered(1)]);
    let list = parse(&[("DestList", &data), ("1", &long)]);
    assert!(
        said(&list.errors, "6 bytes after the link"),
        "{:?}",
        list.errors
    );
}

#[test]
fn streams_sharing_sectors_are_not_read_over_and_over() {
    let big = vec![0x41; 64 * 1024];
    let names: Vec<String> = (2..200u32).map(|n| format!("{n:x}")).collect();
    let mut streams: Vec<(&str, &[u8])> = vec![("DestList", &[]), ("1", &big)];
    streams.extend(names.iter().map(|n| (n.as_str(), &[][..])));
    let mut file = cfb(&streams);
    let shared = dir_entry(&file, "1");
    let start_and_size = file[shared + 116..shared + 128].to_vec();
    for name in &names {
        let at = dir_entry(&file, name);
        file[at + 116..at + 128].copy_from_slice(&start_and_size);
    }
    let size = file.len();
    let list = parse_automatic(file).unwrap();
    assert_eq!(list.entries.len(), 199);
    let refused = list
        .entries
        .iter()
        .filter(|e| matches!(e, Err(e) if e.to_string().contains("shared")))
        .count();
    assert!(refused >= 199 - size / big.len(), "{refused}");
}

#[test]
fn two_streams_of_one_name_are_reported() {
    let file = cfb(&[("DestList", &[]), ("1", &link("a")), ("1", &link("b"))]);
    let list = parse_automatic(file).unwrap();
    assert!(said(&list.errors, "not reachable"), "{:?}", list.errors);
}

#[test]
fn a_directory_of_storages_is_refused_before_it_is_walked() {
    let names: Vec<String> = (1..=40u32).map(|n| format!("{n:x}")).collect();
    let streams: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &[][..])).collect();
    let mut file = cfb(&streams);
    for name in &names {
        let at = dir_entry(&file, name);
        file[at + 66] = 1;
    }
    let error = parse_automatic(file).unwrap_err().to_string();
    assert!(error.contains("exceeds limit 16"), "{error}");
}

#[test]
fn a_storage_is_reported() {
    let mut file = cfb(&[("DestList", &[]), ("x", &[])]);
    let at = dir_entry(&file, "x");
    file[at + 66] = 1;
    let list = parse_automatic(file).unwrap();
    assert!(said(&list.errors, "storage"), "{:?}", list.errors);
}

#[test]
fn the_size_limit_comes_first() {
    let error = parse_automatic(vec![0; MAX_JUMPLIST_SIZE + 1]).unwrap_err();
    assert!(
        error.to_string().contains(&MAX_JUMPLIST_SIZE.to_string()),
        "{error}"
    );
    assert!(parse_automatic(vec![0; 100]).is_err());
}

#[test]
fn flipped_bytes_do_not_panic() {
    let data = destlist(4, &[numbered(1)]);
    let file = cfb(&[("DestList", &data), ("1", &link("a"))]);
    for at in 0..file.len() {
        for value in [0, 1, 0x7F, 0xFF] {
            let mut file = file.clone();
            file[at] = value;
            let _ = parse_automatic(file);
        }
    }
}
