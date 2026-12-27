mod common;

use common::{
    Dest, LNK_CLASS, LinkBuilder, cfb, custom, destlist, dir_entry, known_category, named_category,
    shared_strings, string_bytes, tasks_category,
};
use forensic_rs::err::ErrorKind;
use forensic_rs::prelude::*;
use frnsc_shell::{
    AutomaticDestinations, AutomaticEntry, Category, CustomDestinations, CustomEntry,
    MAX_JUMPLIST_ENTRIES, MAX_JUMPLIST_ITEMS, MAX_JUMPLIST_SIZE, MAX_LNK_SIZE, parse_automatic,
    parse_automatic_with_max_storages, parse_custom, parse_destlist,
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
fn a_very_long_path_does_not_hide_a_later_truncation() {
    let path: &'static str = Box::leak("p".repeat(40_000).into_boxed_str());
    let long = Dest {
        path,
        ..Default::default()
    };
    let mut data = destlist(4, &[long, numbered(2), numbered(3)]);
    data[4..8].copy_from_slice(&50u32.to_le_bytes());
    data.truncate(data.len() - 10);
    let list = parse_destlist(&data).unwrap();
    assert_eq!(list.entries.len(), 2);
    assert_eq!(list.entries[0].path, path);
    let error = list.error.unwrap().to_string();
    assert!(
        error.contains("entry 2 of 50") && error.contains("cut short"),
        "{error}"
    );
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
fn a_link_stream_over_the_limit_is_a_limit_error_naming_it() {
    // Stream `1` of [cfb_4096], one byte over: sectors 3 to 4099, then four more FAT sectors.
    let mut file = cfb_4096();
    let end = 3 + MAX_LNK_SIZE as u32 / 4096 + 1;
    let mut fat: Vec<u32> = (1..=5 * 1024).collect();
    fat[0] = 0xFFFF_FFFD;
    fat[2] = 0xFFFF_FFFE;
    fat[end as usize - 1] = 0xFFFF_FFFE;
    fat[end as usize..].fill(u32::MAX);
    fat[end as usize..end as usize + 4].fill(0xFFFF_FFFD);
    let fat: Vec<u8> = fat.into_iter().flat_map(u32::to_le_bytes).collect();
    file.resize((end as usize + 1) * 4096, 0);
    file[4096..8192].copy_from_slice(&fat[..4096]);
    file.extend(&fat[4096..]);
    file[44..48].copy_from_slice(&5u32.to_le_bytes());
    for i in 0..4 {
        let at = 80 + 4 * i as usize;
        file[at..at + 4].copy_from_slice(&(end + i).to_le_bytes());
    }
    let at = dir_entry(&file, "1");
    file[at + 116..at + 120].copy_from_slice(&3u32.to_le_bytes());
    file[at + 120..at + 128].copy_from_slice(&(MAX_LNK_SIZE as u64 + 1).to_le_bytes());

    let list = parse_automatic(file).unwrap();
    let error = list.entries[0].as_ref().unwrap_err();
    assert_eq!(error.kind(), ErrorKind::LimitExceeded, "{error}");
    assert!(error.to_string().contains("stream '1'"), "{error}");
}

/// Links whose `LinkInfo` strings all point at one long run.
#[test]
fn strings_kept_of_a_custom_list_are_bounded_by_its_size() {
    let shared = LinkBuilder {
        link_info: Some(shared_strings(32_000)),
        ..Default::default()
    };
    let data = custom(&[tasks_category(&vec![shared.build(); 40])]);
    let list = parse_custom(&data).unwrap();
    assert_eq!(list.entries.len(), 40);
    let mut total = 0;
    for entry in &list.entries {
        let errors = &entry.link.errors;
        assert!(errors.iter().any(|e| e.limit().is_some()), "{errors:?}");
        total += string_bytes(entry.link.link_info.as_ref().unwrap());
    }
    assert!(total <= data.len(), "{total} of {}", data.len());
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
    assert!(error.contains("exceeds limit 2"), "{error}");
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

/// Makes storages of the named entries.
fn make_storages(file: &mut [u8], names: &[&str]) {
    for name in names {
        let at = dir_entry(file, name);
        file[at + 66] = 1;
    }
}

#[test]
fn two_storages_are_opened_and_three_are_not() {
    let streams: [(&str, &[u8]); 3] = [("x", &[]), ("y", &[]), ("z", &[])];
    let mut file = cfb(&streams);
    make_storages(&mut file, &["x", "y"]);
    assert!(parse_automatic(file.clone()).is_ok());
    make_storages(&mut file, &["z"]);
    let error = parse_automatic(file).unwrap_err().to_string();
    assert!(error.contains("exceeds limit 2"), "{error}");
}

#[test]
fn a_caller_sets_how_many_storages_are_opened() {
    let mut file = cfb(&[("x", &[]), ("y", &[]), ("z", &[])]);
    make_storages(&mut file, &["x", "y", "z"]);
    let list = parse_automatic_with_max_storages(file.clone(), 3).unwrap();
    assert!(said(&list.errors, "3 storage(s)"), "{:?}", list.errors);
    let error = parse_automatic_with_max_storages(file.clone(), 1).unwrap_err();
    assert!(error.to_string().contains("exceeds limit 1"), "{error}");
    // Setting it for one call leaves the default as it was.
    let error = parse_automatic(file).unwrap_err();
    assert!(error.to_string().contains("exceeds limit 2"), "{error}");
}

#[test]
fn storages_are_counted_where_only_the_difat_chain_leads() {
    let names: Vec<String> = (1..=40u32).map(|n| format!("{n:x}")).collect();
    let streams: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &[][..])).collect();
    let mut file = cfb(&streams);
    // The one FAT sector, sector 0, is listed in a DIFAT sector instead of in the header.
    let difat = (file.len() / 512 - 1) as u32;
    file[68..72].copy_from_slice(&difat.to_le_bytes());
    file[72..76].copy_from_slice(&1u32.to_le_bytes());
    file[76..80].copy_from_slice(&u32::MAX.to_le_bytes());
    let mut sector = [0xFF; 512];
    sector[..4].copy_from_slice(&0u32.to_le_bytes());
    sector[508..].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
    file.extend(sector);
    assert!(parse_automatic(file.clone()).is_ok());
    // Entries well past the first directory sector.
    make_storages(&mut file, &["20", "21", "22"]);
    let error = parse_automatic(file).unwrap_err().to_string();
    assert!(error.contains("exceeds limit 2"), "{error}");
}

/// A compound file of 4096-byte sectors: the FAT, then two directory sectors holding the root
/// and 40 empty streams.
fn cfb_4096() -> Vec<u8> {
    const END: u32 = 0xFFFF_FFFE;
    const NONE: u32 = u32::MAX;
    let mut file = vec![0; 3 * 4096 + 4096];
    file[..8].copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
    for (at, value) in [(26, 4u16), (28, 0xFFFE), (30, 12), (32, 6)] {
        file[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }
    for (at, value) in [(44, 1u32), (48, 1), (56, 4096), (60, END), (68, END)] {
        file[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    file[80..512].fill(0xFF);
    file[4096..8192].fill(0xFF);
    for (i, next) in [0xFFFF_FFFD, 2, END].into_iter().enumerate() {
        file[4096 + i * 4..4100 + i * 4].copy_from_slice(&u32::to_le_bytes(next));
    }
    for i in 0..41u32 {
        let name = if i == 0 {
            "Root Entry".to_string()
        } else {
            format!("{i:x}")
        };
        let name = common::utf16z(&name);
        let e = &mut file[8192 + i as usize * 128..][..128];
        e[..name.len()].copy_from_slice(&name);
        e[64..66].copy_from_slice(&(name.len() as u16).to_le_bytes());
        e[66] = if i == 0 { 5 } else { 2 };
        let right = if i == 0 || i == 40 { NONE } else { i + 1 };
        let child = if i == 0 { 1 } else { NONE };
        for (at, value) in [(68, NONE), (72, right), (76, child), (116, END)] {
            e[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
    }
    file
}

#[test]
fn storages_are_counted_in_4096_byte_sectors() {
    let mut file = cfb_4096();
    assert_eq!(parse_automatic(file.clone()).unwrap().entries.len(), 40);
    // Entries of the second directory sector.
    make_storages(&mut file, &["22", "23", "24"]);
    let error = parse_automatic(file).unwrap_err().to_string();
    assert!(error.contains("exceeds limit 2"), "{error}");
}

fn names(list: &CustomDestinations) -> Vec<String> {
    let name = |e: &CustomEntry| e.link.strings.name.clone().unwrap_or_default();
    list.entries.iter().map(name).collect()
}

fn three_links() -> Vec<u8> {
    custom(&[tasks_category(&[link("one"), link("two"), link("three")])])
}

/// Where the nth link of a file starts.
fn link_at(data: &[u8], n: usize) -> usize {
    let guids = data
        .windows(16)
        .enumerate()
        .filter(|(_, w)| *w == LNK_CLASS);
    // Each link holds the class GUID too, four bytes in.
    guids.map(|(i, _)| i).step_by(2).nth(n).unwrap() + 16
}

#[test]
fn three_category_types() {
    let data = custom(&[
        named_category("Pinned ñ", &[link("a"), link("b")]),
        known_category(1),
        known_category(2),
        known_category(9),
        tasks_category(&[link("c")]),
    ]);
    let list = parse_custom(&data).unwrap();
    assert!(list.errors.is_empty(), "{:?}", list.errors);
    let pinned = Category::Custom("Pinned ñ".into());
    assert_eq!(
        list.categories,
        [
            pinned.clone(),
            Category::Frequent,
            Category::Recent,
            Category::Unknown(9),
            Category::Tasks,
        ]
    );
    assert_eq!(names(&list), ["a", "b", "c"]);
    let of: Vec<_> = list.entries.iter().map(|e| e.category.as_ref()).collect();
    assert_eq!(of, [Some(&pinned), Some(&pinned), Some(&Category::Tasks)]);
    assert!(list.entries.iter().all(|e| !e.carved));
    assert!(list.entries.iter().all(|e| e.link.errors.is_empty()));
}

#[test]
fn no_categories_and_not_the_format() {
    let list = parse_custom(&custom(&[])).unwrap();
    assert!(list.entries.is_empty() && list.errors.is_empty());
    assert!(parse_custom(&[]).is_err());
    assert!(parse_custom(&[2, 0, 0, 0, 0, 0, 0, 0]).is_err());
    let mut data = three_links();
    data[0] = 3;
    assert!(parse_custom(&data).is_err());
    let error = parse_custom(&vec![0; MAX_JUMPLIST_SIZE + 1]).unwrap_err();
    assert!(error.to_string().contains("limit"), "{error}");
}

#[test]
fn a_break_falls_back_to_the_signature() {
    let sound = three_links();
    let mut data = sound.clone();
    let second = link_at(&data, 1);
    data[second] = 0;
    let list = parse_custom(&data).unwrap();
    assert_eq!(names(&list), ["one", "three"]);
    assert_eq!(list.entries[0].category, Some(Category::Tasks));
    assert!(!list.entries[0].carved);
    assert_eq!(list.entries[1].category, None);
    assert!(list.entries[1].carved);
    assert_eq!(list.errors.len(), 1, "{:?}", list.errors);

    // A damaged class GUID leaves the link itself to be found.
    let mut data = sound.clone();
    data[second - 16] = 0;
    let list = parse_custom(&data).unwrap();
    assert_eq!(names(&list), ["one", "two", "three"]);
    assert!(list.entries[1].carved && list.entries[2].carved);
    assert_eq!(list.errors.len(), 1, "{:?}", list.errors);
}

#[test]
fn a_link_with_no_end_keeps_its_place_and_hides_none() {
    let mut data = three_links();
    let third = link_at(&data, 2);
    // The terminal block of the second link becomes a block larger than the file.
    let terminal = third - 20;
    data[terminal..terminal + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    let list = parse_custom(&data).unwrap();
    assert_eq!(names(&list), ["one", "two", "three"]);
    assert_eq!(list.entries[1].category, Some(Category::Tasks));
    assert!(!list.entries[1].carved && !list.entries[1].link.errors.is_empty());
    assert!(list.entries[2].carved);
    assert_eq!(list.errors.len(), 1, "{:?}", list.errors);
}

#[test]
fn a_link_that_swallows_the_next_one_does_not_hide_it() {
    let inner = link("inner");
    let outer = LinkBuilder {
        name: Some("outer"),
        extra: vec![common::block(0xA000_00FF, &inner)],
        ..Default::default()
    };
    let data = custom(&[tasks_category(&[outer.build()])]);
    let list = parse_custom(&data).unwrap();
    assert_eq!(names(&list), ["outer"]);
    assert!(
        said(&list.errors, "1 link header(s) inside"),
        "{:?}",
        list.errors
    );

    // With the structure broken after it, the inner one is read too.
    let mut data = data;
    let footer = data.len() - 4;
    data[footer] = 0;
    let list = parse_custom(&data).unwrap();
    assert_eq!(names(&list), ["outer", "inner"]);
    assert!(list.entries[1].carved);
}

#[test]
fn data_after_the_last_category_is_reported_and_searched() {
    let mut data = custom(&[tasks_category(&[link("a")])]);
    data.extend([7; 10]);
    let list = parse_custom(&data).unwrap();
    assert!(said(&list.errors, "10 bytes after"), "{:?}", list.errors);

    // A category count that is too low.
    let mut data = custom(&[tasks_category(&[link("a")]), tasks_category(&[link("b")])]);
    data[4] = 1;
    let list = parse_custom(&data).unwrap();
    assert_eq!(names(&list), ["a", "b"]);
    assert!(list.entries[1].carved);
    assert_eq!(list.errors.len(), 1, "{:?}", list.errors);
}

#[test]
fn long_category_names_are_cut_and_counted() {
    let long = "x".repeat(65_535);
    let data = custom(&[
        named_category(&long, &[link("a")]),
        named_category(&long, &[link("b")]),
    ]);
    let list = parse_custom(&data).unwrap();
    let cut = Category::Custom("x".repeat(260));
    assert_eq!(list.categories, [cut.clone(), cut.clone()]);
    assert_eq!(list.entries[1].category, Some(cut));
    assert_eq!(list.errors.len(), 1, "{:?}", list.errors);
    let error = &list.errors[0];
    assert_eq!(error.kind(), ErrorKind::LimitExceeded, "{error}");
    assert!(error.to_string().contains("category name"), "{error}");
}

#[test]
fn hostile() {
    let data = custom(&[
        named_category("n", &[link("a")]),
        known_category(1),
        tasks_category(&[link("b")]),
    ]);
    for end in 0..data.len() {
        match parse_custom(&data[..end]) {
            Ok(list) => assert!(!list.errors.is_empty(), "cut at {end}"),
            Err(_) => assert!(end < 12, "cut at {end}"),
        }
    }

    // Counts far past what is there.
    let mut many = data.clone();
    many[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
    let list = parse_custom(&many).unwrap();
    assert_eq!(list.entries.len(), 2);
    assert_eq!(list.errors.len(), 1, "{:?}", list.errors);
    let mut many = custom(&[tasks_category(&[link("a")])]);
    many[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
    let list = parse_custom(&many).unwrap();
    assert_eq!(list.entries.len(), 1);
    assert_eq!(list.errors.len(), 1, "{:?}", list.errors);

    // More categories than are kept.
    let categories = vec![known_category(1); MAX_JUMPLIST_ENTRIES + 1];
    let list = parse_custom(&custom(&categories)).unwrap();
    assert_eq!(list.categories.len(), MAX_JUMPLIST_ENTRIES);
    assert!(said(&list.errors, "exceeds limit"), "{:?}", list.errors);

    // More entries than are read, in order and by signature.
    let links = vec![link("a"); MAX_JUMPLIST_ENTRIES + 1];
    let mut file = custom(&[tasks_category(&links)]);
    let list = parse_custom(&file).unwrap();
    assert_eq!(list.entries.len(), MAX_JUMPLIST_ENTRIES);
    assert!(said(&list.errors, "exceeds limit"), "{:?}", list.errors);
    file[12] = 9; // no such category type
    let list = parse_custom(&file).unwrap();
    assert_eq!(list.entries.len(), MAX_JUMPLIST_ENTRIES);
    assert!(list.entries.iter().all(|e| e.carved));
    assert!(said(&list.errors, "exceeds limit"), "{:?}", list.errors);
}

/// Headers that each claim the rest of the file and point every string at one long run: what
/// is kept of them must not be the run once for each.
#[test]
fn carved_links_do_not_share_bytes() {
    let mut header = link("x");
    header.truncate(0x4C);
    header[20..24].copy_from_slice(&0x82u32.to_le_bytes()); // LinkInfo, Unicode
    let count = 2_000;
    let each = 0x4C + 36;
    let run = count * each;
    let mut data = [2u32, 1, 0].map(u32::to_le_bytes).concat();
    for i in 0..count {
        let offset = (run - i * each - 0x4C) as u32;
        data.extend(&header);
        let info = [u32::MAX, 0x24, 1, 0, offset, 0, offset, offset, offset];
        data.extend(info.map(u32::to_le_bytes).concat());
    }
    data.resize(data.len() + 200_000, b'A');
    let list = parse_custom(&data).unwrap();
    assert_eq!(list.entries.len(), count);
    let kept = |e: &CustomEntry| {
        let info = e.link.link_info.as_ref().unwrap();
        info.local_base_path.as_ref().map_or(0, String::len)
    };
    let total: usize = list.entries.iter().map(kept).sum();
    assert!(total <= data.len(), "{total}");
    let reread = |e: &&ForensicError| e.to_string().contains("re-read budget");
    let error = list.errors.iter().find(reread).expect("the budget error");
    assert_eq!(error.kind(), ErrorKind::LimitExceeded, "{error}");
}

/// A carved link whose name holds a link header: nothing after it may be lost.
#[test]
fn a_header_inside_a_carved_link_does_not_cut_it() {
    let header = "L\0\0\0\u{1}\u{14}\u{2}\0\0\0\0\0\u{c0}\0\0\0\0\0\0F";
    let probe = LinkBuilder {
        unicode: false,
        name: Some(header),
        arguments: Some("-enc EVIL"),
        ..Default::default()
    };
    let mut data = custom(&[tasks_category(&[probe.build(), link("next")])]);
    data[12] = 9; // no such category type, so every link is carved
    let list = parse_custom(&data).unwrap();
    let first = &list.entries[0].link;
    assert_eq!(first.strings.arguments.as_deref(), Some("-enc EVIL"));
    assert_eq!(first.strings.name.as_deref(), Some(header));
    assert!(first.errors.is_empty(), "{:?}", first.errors);
    // The header inside is still searched.
    assert_eq!(list.entries.len(), 3);
    assert_eq!(names(&list)[2], "next");
    assert_eq!(list.errors.len(), 1, "{:?}", list.errors);
}

/// A link whose name holds a link header, then `-enc EVIL`.
fn probe() -> Vec<u8> {
    let probe = LinkBuilder {
        unicode: false,
        name: Some("L\0\0\0\u{1}\u{14}\u{2}\0\0\0\0\0\u{c0}\0\0\0\0\0\0F"),
        arguments: Some("-enc EVIL"),
        ..Default::default()
    };
    probe.build()
}

fn has_arguments(list: &CustomDestinations) -> bool {
    let arguments = |e: &CustomEntry| e.link.strings.arguments.as_deref() == Some("-enc EVIL");
    list.entries.iter().any(arguments)
}

#[test]
fn a_carved_link_with_no_end_keeps_what_follows_a_header_inside_it() {
    let mut cut = probe();
    cut.truncate(cut.len() - 4); // no terminal block
    let mut data = custom(&[tasks_category(&[cut])]);
    data[12] = 9;
    let list = parse_custom(&data).unwrap();
    assert!(has_arguments(&list), "{list:?}");
    assert!(!list.entries[0].link.errors.is_empty());
}

#[test]
fn links_with_no_end_before_a_probe_do_not_spend_its_re_read() {
    let mut decoy = link("");
    decoy.truncate(0x4C);
    decoy[20..24].fill(0); // no flags
    decoy.extend([0xFF; 4]);
    let mut data = [2u32, 1, 0].map(u32::to_le_bytes).concat();
    data.extend([decoy.clone(), decoy, probe()].concat());
    let list = parse_custom(&data).unwrap();
    assert!(has_arguments(&list), "{list:?}");
}

/// Links that keep many shell items, or many errors, for their size.
fn dense_links() -> [Vec<u8>; 2] {
    let items = LinkBuilder {
        id_list: Some(vec![vec![3, 0, 0]; 255]),
        ..Default::default()
    };
    let errors = LinkBuilder {
        extra: vec![common::block(0xA000_0001, &[]); 255],
        ..Default::default()
    };
    [items.build(), errors.build()]
}

fn kept<'a>(links: impl Iterator<Item = &'a frnsc_shell::ShellLink>) -> usize {
    links
        .map(|l| l.id_list.as_ref().map_or(0, |list| list.items.len()) + l.errors.len())
        .sum()
}

#[test]
fn custom_items_and_errors_have_a_budget() {
    assert_eq!(MAX_JUMPLIST_ITEMS, 200_000);
    for dense in dense_links() {
        let mut file = custom(&[tasks_category(&vec![dense; 1_000])]);
        for carved in [false, true] {
            if carved {
                file[12] = 9;
            }
            let list = parse_custom(&file).unwrap();
            let total = kept(list.entries.iter().map(|e| &e.link));
            assert!(total <= MAX_JUMPLIST_ITEMS, "{total}");
            assert!(total > MAX_JUMPLIST_ITEMS - 1_000, "{total}");
            assert!(
                said(&list.errors, "MAX_JUMPLIST_ITEMS"),
                "{:?}",
                list.errors
            );
        }
    }
}

#[test]
fn automatic_items_and_errors_have_a_budget() {
    let names: Vec<String> = (1..=1_000u32).map(|n| format!("{n:x}")).collect();
    let dest = destlist(4, &(1..=1_000).map(numbered).collect::<Vec<_>>());
    for dense in dense_links() {
        let mut streams: Vec<(&str, &[u8])> =
            names.iter().map(|n| (n.as_str(), &dense[..])).collect();
        // Without a DestList every link is an orphan; with one, every entry stays listed.
        for listed in [false, true] {
            if listed {
                streams.push(("DestList", &dest));
            }
            let list = parse(&streams);
            let found = list.entries.iter().filter_map(|e| e.as_ref().ok());
            let total = kept(found.filter_map(|e| e.link.as_ref()));
            assert!(total <= MAX_JUMPLIST_ITEMS, "{total}");
            assert!(total > MAX_JUMPLIST_ITEMS - 1_000, "{total}");
            assert!(
                said(&list.errors, "MAX_JUMPLIST_ITEMS"),
                "{:?}",
                list.errors
            );
            if listed {
                assert_eq!(list.entries.len(), 1_000);
            }
        }
    }
}

#[test]
fn bad_names_and_a_header_field_are_reported() {
    let mut data = custom(&[named_category("ab", &[link("a")])]);
    data[8] = 1;
    data[18..20].copy_from_slice(&0xD800u16.to_le_bytes());
    let list = parse_custom(&data).unwrap();
    assert_eq!(list.categories, [Category::Custom("\u{fffd}b".into())]);
    assert_eq!(list.entries.len(), 1);
    assert!(
        said(&list.errors, "third header field"),
        "{:?}",
        list.errors
    );
    assert!(said(&list.errors, "not valid UTF-16"), "{:?}", list.errors);
    assert_eq!(list.errors.len(), 2, "{:?}", list.errors);
}
