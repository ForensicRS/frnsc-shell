//! Windows shell data for forensic-rs: shell items, the building block of ShellBags, shortcuts
//! and Jump Lists.

#![forbid(unsafe_code)]

mod idlist;
mod item;

pub use idlist::{IdList, MAX_ID_LIST_ITEMS, parse_id_list, push_segment};
pub use item::{ArchiveEntry, FileEntry, NetworkLocation, ShellItem, parse_shell_item};
