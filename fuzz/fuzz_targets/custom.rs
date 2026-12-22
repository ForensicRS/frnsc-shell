#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(list) = frnsc_shell::parse_custom(data) else {
        return;
    };
    for entry in &list.entries {
        // The bytes an entry says it was read from give the same link again.
        let bytes = &data[entry.offset..entry.offset + entry.len];
        let again = frnsc_shell::parse_link(bytes).expect("the link reads again");
        assert_eq!(again.size, entry.link.size);
        assert_eq!(again.target(), entry.link.target());
    }
});
