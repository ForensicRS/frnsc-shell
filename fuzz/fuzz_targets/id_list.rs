#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let list = frnsc_shell::parse_id_list(data);
    assert!(list.used <= data.len());
    assert!(list.items.len() <= frnsc_shell::MAX_ID_LIST_ITEMS);
    let _ = list.path();
});
