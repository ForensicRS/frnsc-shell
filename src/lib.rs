//! Windows shell data for forensic-rs: shell items, the building block of ShellBags, shortcuts
//! and Jump Lists.

#![forbid(unsafe_code)]

mod item;

pub use item::{ArchiveEntry, FileEntry, NetworkLocation, ShellItem, parse_shell_item};
