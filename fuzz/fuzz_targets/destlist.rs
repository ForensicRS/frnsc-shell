#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(list) = frnsc_shell::parse_destlist(data) {
        // Every entry takes more than 100 bytes: none comes from the declared count alone.
        assert!(list.entries.len() <= data.len() / 100);
    }
});
