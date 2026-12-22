//! Jump Lists: the recent and pinned items Windows keeps for each application.
//! `*.automaticDestinations-ms` files are compound files holding one link per stream and a
//! `DestList` stream describing them. `*.customDestinations-ms` files hold categories of links
//! one after the other.

mod automatic;
mod custom;
mod destlist;

use forensic_rs::prelude::*;

pub use automatic::{AutomaticDestinations, AutomaticEntry, parse_automatic};
pub use custom::{Category, CustomDestinations, CustomEntry, parse_custom};
pub use destlist::{DestEntry, DestList, parse_destlist};

/// The largest Jump List file read.
pub const MAX_JUMPLIST_SIZE: usize = 64 * 1024 * 1024;

/// The most entries read from one Jump List.
pub const MAX_JUMPLIST_ENTRIES: usize = 100_000;

const ARTIFACT: &str = "JumpList";

fn invalid(reason: String) -> ForensicError {
    ForensicError::invalid_format(ARTIFACT, reason)
}

fn too_many_entries() -> ForensicError {
    ForensicError::limit_exceeded(
        ARTIFACT,
        LimitExceeded::EntriesPerContainer {
            at: MAX_JUMPLIST_ENTRIES as u64 + 1,
            max: MAX_JUMPLIST_ENTRIES as u64,
        },
    )
}
