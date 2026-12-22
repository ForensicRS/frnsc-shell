#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(list) = frnsc_shell::parse_automatic(data.to_vec()) else {
        return;
    };
    assert!(list.entries.len() <= frnsc_shell::MAX_JUMPLIST_ENTRIES);
    for entry in list.entries.iter().flatten() {
        // An entry always has something to show, and says why when it has no link.
        assert!(entry.dest.is_some() || entry.link.is_some());
        assert_eq!(entry.link.is_none(), entry.no_link.is_some());
        if let Some(link) = &entry.link {
            assert!(entry.stream.is_some());
            let _ = link.target();
            let _ = link.anomalies();
        }
    }
});
