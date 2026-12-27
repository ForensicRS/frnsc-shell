//! Windows shell data for forensic-rs: shell items, the building block of ShellBags, shortcuts
//! and Jump Lists.

#![forbid(unsafe_code)]

mod error;
mod idlist;
mod item;
mod jumplist;
mod lnk;
mod open;
mod parser;

pub use idlist::{IdList, MAX_ID_LIST_ITEMS, parse_id_list, push_segment};
pub use item::{ArchiveEntry, FileEntry, NetworkLocation, ShellItem, parse_shell_item};
pub use jumplist::{
    AutomaticDestinations, AutomaticEntry, Category, CustomDestinations, CustomEntry, DestEntry,
    DestList, MAX_JUMPLIST_ENTRIES, MAX_JUMPLIST_ITEMS, MAX_JUMPLIST_SIZE, NoLink, parse_automatic,
    parse_automatic_with_max_storages, parse_custom, parse_destlist,
};
pub use lnk::{
    ExtraData, LinkHeader, LinkInfo, LnkAnomaly, MAX_EXTRA_BLOCKS, MAX_LNK_SIZE, PathSource,
    ShellLink, StringData, Tracker, has_trailing_data, is_link_header, parse_link,
};
pub use open::format::{
    AutomaticDestinationsFormatFactory, CustomDestinationsFormatFactory, LnkFormatFactory,
};
pub use open::hook::{JumpListHook, LnkHook};
pub use parser::jumplist::{FIELDS as JUMPLIST_FIELDS, JumpListParserFactory};
pub use parser::lnk::{FIELDS as LNK_FIELDS, LnkParserFactory};
