//! ITEMIDLIST: shell items one after another, up to a zero size, as [MS-SHLLINK] `IDList` and
//! Jump Lists store them.

use forensic_rs::prelude::*;

use crate::item::{ShellItem, parse_shell_item};

/// The most items read from one ID list.
pub const MAX_ID_LIST_ITEMS: usize = 256;

/// A decoded ITEMIDLIST. One bad item does not hide the others.
#[derive(Debug)]
pub struct IdList {
    /// One result per item, in order.
    pub items: Vec<ForensicResult<ShellItem>>,
    /// Why the walk stopped early; `items` holds what was read until then.
    pub error: Option<ForensicError>,
    /// Bytes consumed, including the two-byte terminator when it was reached.
    pub used: usize,
    /// Joined while walking: a failed item's class byte is not in its error.
    path: String,
}

impl IdList {
    /// The path the items spell; `None` without items. A bad item is the segment `<0x??>`, its
    /// class byte.
    ///
    /// Worked out while the list was read: editing [items](Self::items) does not change it.
    pub fn path(&self) -> Option<String> {
        (!self.items.is_empty()).then(|| self.path.clone())
    }
}

/// Walks the items of `data`, which starts at the first item's size.
pub fn parse_id_list(data: &[u8]) -> IdList {
    let mut items = Vec::new();
    let mut path = String::new();
    let mut used = 0;
    let error = loop {
        let rest = data.get(used..).unwrap_or_default();
        let Some(&size) = rest.first_chunk::<2>() else {
            break Some(corrupted(used, "no terminator".into()));
        };
        let size = usize::from(u16::from_le_bytes(size));
        if size == 0 {
            used += 2;
            break None;
        }
        if items.len() == MAX_ID_LIST_ITEMS {
            let limit = LimitExceeded::EntriesPerContainer {
                at: MAX_ID_LIST_ITEMS as u64 + 1,
                max: MAX_ID_LIST_ITEMS as u64,
            };
            break Some(ForensicError::limit_exceeded(
                "ID list items (MAX_ID_LIST_ITEMS)",
                limit,
            ));
        }
        // A size that does not cover itself would never advance.
        let Some(raw) = rest.get(..size).filter(|_| size >= 2) else {
            break Some(corrupted(
                used,
                format!("item size {size} with {} bytes left", rest.len()),
            ));
        };
        let item = parse_shell_item(raw);
        match &item {
            Ok(item) => append(&mut path, &item.name(), item.is_absolute()),
            Err(_) => {
                let class_type = raw.get(2).copied().unwrap_or_default();
                append(&mut path, &format!("<0x{class_type:02x}>"), false);
            }
        }
        items.push(item);
        used += size;
    };
    IdList {
        items,
        error,
        used,
        path,
    }
}

/// `segment` under `parent`; an absolute segment, or an empty parent, starts over.
pub fn push_segment(parent: &str, segment: &str, absolute: bool) -> String {
    let mut path = parent.to_string();
    append(&mut path, segment, absolute);
    path
}

/// [push_segment] in place, so that a long list is not copied once per item.
fn append(path: &mut String, segment: &str, absolute: bool) {
    if absolute || path.is_empty() {
        path.clear();
    } else {
        path.truncate(path.trim_end_matches('\\').len());
        path.push('\\');
    }
    path.push_str(segment);
}

fn corrupted(position: usize, reason: String) -> ForensicError {
    ForensicError::format_corrupted("ID list", position as u64, reason.into())
}
