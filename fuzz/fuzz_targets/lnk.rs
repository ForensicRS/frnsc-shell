#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(link) = frnsc_shell::parse_link(data) else {
        return;
    };
    assert!(link.size <= data.len());
    let _ = link.target();
    let _ = link.anomalies();
    let _ = frnsc_shell::has_trailing_data(&link, data);
    if let Some(tracker) = &link.extra.tracker {
        let _ = tracker.mac_address();
    }
});
