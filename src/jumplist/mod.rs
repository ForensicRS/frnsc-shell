//! Jump Lists: the recent and pinned items Windows keeps for each application.
//! `*.automaticDestinations-ms` files are compound files holding one link per stream and a
//! `DestList` stream describing them. `*.customDestinations-ms` files hold categories of links
//! one after the other.

mod automatic;
mod custom;
mod destlist;
mod directory;

use forensic_rs::prelude::*;

use crate::lnk::ShellLink;

pub use automatic::{
    AutomaticDestinations, AutomaticEntry, NoLink, parse_automatic,
    parse_automatic_with_max_storages,
};
pub(crate) use automatic::{DEST_LIST, entry_number, parse_compound};
pub use custom::{Category, CustomDestinations, CustomEntry, parse_custom};
pub use destlist::{DestEntry, DestList, parse_destlist};
pub(crate) use directory::walk_directory;

/// The largest Jump List file read.
pub const MAX_JUMPLIST_SIZE: usize = 64 * 1024 * 1024;

/// The most entries read from one Jump List.
pub const MAX_JUMPLIST_ENTRIES: usize = 100_000;

/// The most shell items and link errors kept from the links of one Jump List. A link's own
/// limits would otherwise multiply into gigabytes across a file.
pub const MAX_JUMPLIST_ITEMS: usize = 200_000;

/// The most storages a compound file may have to be opened, unless the caller sets another
/// number. A Jump List has none.
pub(crate) const DEFAULT_MAX_STORAGES: usize = 2;

const ARTIFACT: &str = "JumpList";

/// What is left of [MAX_JUMPLIST_ITEMS].
#[derive(Default)]
struct ItemBudget(usize);

impl ItemBudget {
    /// Counts what `link` keeps. `false` if it does not fit: the link is to be dropped, and
    /// no more read.
    fn take(&mut self, link: &ShellLink) -> bool {
        let items = link.id_list.as_ref().map_or(0, |list| list.items.len());
        self.0 = self.0.saturating_add(items + link.errors.len());
        self.0 <= MAX_JUMPLIST_ITEMS
    }
}

fn too_many_items() -> ForensicError {
    ForensicError::limit_exceeded(
        "JumpList shell items and link errors (MAX_JUMPLIST_ITEMS)",
        LimitExceeded::EntriesPerContainer {
            at: MAX_JUMPLIST_ITEMS as u64 + 1,
            max: MAX_JUMPLIST_ITEMS as u64,
        },
    )
}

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
