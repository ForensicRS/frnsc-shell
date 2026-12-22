mod common;

use common::*;
use forensic_rs::err::ErrorKind;
use frnsc_shell::{MAX_ID_LIST_ITEMS, parse_id_list, push_segment};

/// Claims five bytes, too few for a file entry.
const SHORT_DIRECTORY: [u8; 5] = [5, 0, 0x31, 0, 0];

fn users() -> Vec<u8> {
    directory("Users", "Users", 0, 0, 0)
}

#[test]
fn joins_a_path() {
    let data = id_list(&[
        my_computer(),
        volume(r"C:\"),
        users(),
        file_item("a.txt", "a.txt"),
    ]);
    let list = parse_id_list(&data);
    assert_eq!(list.path().as_deref(), Some(r"C:\Users\a.txt"));
    assert_eq!(list.items.len(), 4);
    assert!(list.items.iter().all(Result::is_ok));
    assert_eq!(list.used, data.len());
    assert!(list.error.is_none());
}

#[test]
fn bytes_after_the_terminator_are_not_consumed() {
    let mut data = id_list(&[users()]);
    let len = data.len();
    data.extend_from_slice(b"next structure");
    let list = parse_id_list(&data);
    assert_eq!(list.used, len);
    assert!(list.error.is_none());
}

#[test]
fn a_bad_item_leaves_the_others() {
    let data = id_list(&[volume(r"C:\"), SHORT_DIRECTORY.to_vec(), users()]);
    let list = parse_id_list(&data);
    assert_eq!(list.items.len(), 3);
    assert!(list.items[0].is_ok() && list.items[1].is_err() && list.items[2].is_ok());
    assert_eq!(list.path().as_deref(), Some(r"C:\<0x31>\Users"));
    assert_eq!(list.used, data.len());
    assert!(list.error.is_none());
}

#[test]
fn an_item_without_a_class_byte_is_class_zero() {
    let list = parse_id_list(&id_list(&[vec![2, 0], users()]));
    assert!(list.items[0].is_err());
    assert_eq!(list.path().as_deref(), Some(r"<0x00>\Users"));
    assert!(list.error.is_none());
}

#[test]
fn missing_terminator_and_overrun_report_and_keep() {
    let good = users();
    // Nothing, half a size, and an item longer than what is left.
    for tail in [&[][..], &[0x20], &[0x40, 0, 0x31]] {
        let data = [&good[..], tail].concat();
        let list = parse_id_list(&data);
        assert!(list.error.is_some(), "{tail:?}");
        assert_eq!(list.items.len(), 1, "{tail:?}");
        assert_eq!(list.path().as_deref(), Some("Users"));
        assert_eq!(list.used, good.len());
    }
}

#[test]
fn a_size_below_the_size_field_stops_the_walk() {
    let good = users();
    let list = parse_id_list(&[&good[..], &[1, 0, 0, 0]].concat());
    assert!(list.error.is_some());
    assert_eq!(list.items.len(), 1);
    assert_eq!(list.used, good.len());
}

#[test]
fn item_cap() {
    let data = id_list(&vec![users(); 300]);
    let list = parse_id_list(&data);
    assert_eq!(list.items.len(), MAX_ID_LIST_ITEMS);
    assert_eq!(MAX_ID_LIST_ITEMS, 256);
    let error = list.error.unwrap();
    assert_eq!(error.kind(), ErrorKind::LimitExceeded, "{error}");
    assert_eq!(list.used, 256 * users().len());

    let full = parse_id_list(&id_list(&vec![users(); 256]));
    assert_eq!(full.items.len(), 256);
    assert!(full.error.is_none());
}

#[test]
fn empty() {
    let list = parse_id_list(&[0, 0]);
    assert!(list.items.is_empty());
    assert_eq!(list.path(), None);
    assert!(list.error.is_none());
    assert_eq!(list.used, 2);
}

#[test]
fn segments_join_with_one_separator() {
    assert_eq!(push_segment(r"C:\", "Users", false), r"C:\Users");
    assert_eq!(push_segment(r"C:\Users", "a", false), r"C:\Users\a");
    assert_eq!(push_segment("", "Users", false), "Users");
    assert_eq!(push_segment("My Computer", r"C:\", true), r"C:\");
}
