//! `*.customDestinations-ms`: the lists an application builds itself. A header with a count,
//! then categories, each ended by a footer and holding links one after the other, each behind
//! the link class GUID (libyal dtformats, "Jump lists format").

use forensic_rs::prelude::*;

use super::{
    ARTIFACT, ItemBudget, MAX_JUMPLIST_ENTRIES, MAX_JUMPLIST_SIZE, invalid, too_many_entries,
    too_many_items,
};
use crate::lnk::{LINK_CLSID, MAX_LNK_SIZE, ShellLink, is_link_header, parse_link};

const HEADER_SIZE: usize = 12;
const VERSION: u32 = 2;
const FOOTER: u32 = 0xBABF_FBAB;
/// The bytes [is_link_header] looks at.
const SIGNATURE_SIZE: usize = 20;
/// The most UTF-16 units kept of a category name. Each entry holds a copy of it, so a long
/// one would otherwise take memory many times the file's size.
const MAX_CATEGORY_NAME: usize = 260;
/// More than reading a link that has no end costs past [ShellLink::size]: the one structure it
/// is cut in is an ID list or a few capped strings.
const FAILED_READ_SLACK: usize = 1024 * 1024;

/// A category of a custom destinations list.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Category {
    /// One the application named.
    Custom(String),
    /// The system's list of frequent items, which the file only refers to.
    Frequent,
    /// The system's list of recent items, which the file only refers to.
    Recent,
    /// The application's tasks.
    Tasks,
    /// A system list with another identifier.
    Unknown(u32),
}

/// One link of a custom destinations file.
#[derive(Debug)]
#[non_exhaustive]
pub struct CustomEntry {
    /// `None` for a carved link: where it belonged is not known.
    pub category: Option<Category>,
    pub link: ShellLink,
    /// Where the link starts in the file.
    pub offset: usize,
    /// How many bytes from `offset` the link was read from. Reading them again gives the same
    /// link.
    pub len: usize,
    /// Found by its header signature, not by walking the file's structure.
    pub carved: bool,
}

/// A decoded `*.customDestinations-ms` file.
#[derive(Debug)]
#[non_exhaustive]
pub struct CustomDestinations {
    /// The categories whose start could be read, in order, with or without entries.
    pub categories: Vec<Category>,
    pub entries: Vec<CustomEntry>,
    /// What else could not be read: empty for a sound file. Damage inside a link is in its
    /// [ShellLink::errors].
    pub errors: Vec<ForensicError>,
}

/// Decodes a whole `*.customDestinations-ms` file. An `Err` means it is over the limit or
/// has no custom destinations header. Where the structure breaks, or goes on past the last
/// category, the rest of the file is searched for links.
pub fn parse_custom(data: &[u8]) -> ForensicResult<CustomDestinations> {
    if data.len() > MAX_JUMPLIST_SIZE {
        return Err(ForensicError::limit_exceeded(
            ARTIFACT,
            LimitExceeded::MaterializedBytes {
                at: data.len() as u64,
                max: MAX_JUMPLIST_SIZE as u64,
            },
        ));
    }
    let mut r = ByteReader::new(data);
    let (Ok(version), Ok(count), Ok(unknown)) = (r.read_u32_le(), r.read_u32_le(), r.read_u32_le())
    else {
        return Err(invalid("no custom destinations header".into()));
    };
    if version != VERSION {
        return Err(invalid(format!("custom destinations version {version}")));
    }

    let mut walk = Walk {
        data,
        at: HEADER_SIZE,
        last_link: None,
        hidden: 0,
        hidden_in_last: 0,
        longest_name: 0,
        bad_names: 0,
        items: ItemBudget::default(),
        rereads_left: data.len() + MAX_JUMPLIST_SIZE,
        list: CustomDestinations {
            categories: Vec::new(),
            entries: Vec::new(),
            errors: Vec::new(),
        },
    };
    if unknown != 0 {
        let what = format!("third header field is {unknown:#010x}, not zero");
        walk.list.errors.push(invalid(what));
    }
    match walk.categories(count) {
        // The search starts inside the last link read, which may have swallowed others.
        Err(Stop::Broken(what)) => {
            walk.list.errors.push(invalid(what));
            let inside = walk.last_link.map(|at| at + SIGNATURE_SIZE);
            walk.carve(inside.unwrap_or(HEADER_SIZE));
        }
        Err(Stop::Full) => {
            walk.list.errors.push(too_many_entries());
            walk.hidden += walk.hidden_in_last;
        }
        Err(Stop::Items) => {
            walk.list.errors.push(too_many_items());
            walk.hidden += walk.hidden_in_last;
        }
        Ok(()) => walk.hidden += walk.hidden_in_last,
    }
    if walk.hidden > 0 {
        let what = format!(
            "{} link header(s) inside other links, not read",
            walk.hidden
        );
        walk.list.errors.push(invalid(what));
    }
    if walk.longest_name > MAX_CATEGORY_NAME {
        let error = ForensicError::limit_exceeded(
            "JumpList category name, cut to 260 characters",
            LimitExceeded::MaterializedBytes {
                at: 2 * walk.longest_name as u64,
                max: 2 * MAX_CATEGORY_NAME as u64,
            },
        );
        walk.list.errors.push(error);
    }
    if walk.bad_names > 0 {
        let what = format!("{} category name(s) not valid UTF-16", walk.bad_names);
        walk.list.errors.push(invalid(what));
    }
    Ok(walk.list)
}

/// Why the structure was not walked to the end.
enum Stop {
    Broken(String),
    /// [MAX_JUMPLIST_ENTRIES] entries or categories were read.
    Full,
    /// The [ItemBudget] is spent.
    Items,
}

struct Walk<'d> {
    data: &'d [u8],
    /// Where the next structure starts.
    at: usize,
    /// Where the last link of the structure starts.
    last_link: Option<usize>,
    /// Link headers inside the links before the last one, and inside the last one.
    hidden: usize,
    hidden_in_last: usize,
    /// The length of the longest category name, in UTF-16 units.
    longest_name: usize,
    bad_names: usize,
    items: ItemBudget,
    /// The bytes left for reading carved links again, past the next header: the file's size
    /// plus [MAX_JUMPLIST_SIZE], so that a few links with no end cannot spend it in a small
    /// file, while the time and memory of the search stay bounded.
    rereads_left: usize,
    list: CustomDestinations,
}

impl<'d> Walk<'d> {
    fn categories(&mut self, count: u32) -> Result<(), Stop> {
        for _ in 0..count {
            if self.list.categories.len() == MAX_JUMPLIST_ENTRIES {
                return Err(Stop::Full);
            }
            self.category()?;
        }
        match self.data.len() - self.at {
            0 => Ok(()),
            left => Err(Stop::Broken(format!(
                "{left} bytes after the last category"
            ))),
        }
    }

    fn category(&mut self) -> Result<(), Stop> {
        let (category, links) = match self.u32("category type")? {
            0 => {
                let name = self.name()?;
                (Category::Custom(name), true)
            }
            1 => match self.u32("category identifier")? {
                1 => (Category::Frequent, false),
                2 => (Category::Recent, false),
                other => (Category::Unknown(other), false),
            },
            2 => (Category::Tasks, true),
            other => return Err(self.broken(4, format!("category type {other}"))),
        };
        self.list.categories.push(category.clone());
        if links {
            for _ in 0..self.u32("entry count")? {
                self.entry(&category)?;
            }
        }
        match self.u32("category footer")? {
            FOOTER => Ok(()),
            other => Err(self.broken(4, format!("{other:#010x} for a category footer"))),
        }
    }

    fn entry(&mut self, category: &Category) -> Result<(), Stop> {
        if self.list.entries.len() == MAX_JUMPLIST_ENTRIES {
            return Err(Stop::Full);
        }
        if self.take(16, "entry class")? != LINK_CLSID {
            return Err(self.broken(16, "an entry that is not a link".into()));
        }
        let start = self.at;
        let rest = self.data.get(start..).unwrap_or_default();
        let window = rest.get(..MAX_LNK_SIZE).unwrap_or(rest);
        let link = parse_link(window).map_err(|error| self.broken(0, error.to_string()))?;
        if !self.items.take(&link) {
            return Err(Stop::Items);
        }
        let size = link.size;
        let ended = link.is_terminated();
        self.hidden += self.hidden_in_last;
        self.hidden_in_last = headers(rest.get(..size).unwrap_or(rest));
        self.last_link = Some(start);
        self.list.entries.push(CustomEntry {
            category: Some(category.clone()),
            link,
            offset: start,
            len: window.len(),
            carved: false,
        });
        if !ended {
            return Err(self.broken(0, "a link with no end".into()));
        }
        self.at += size;
        Ok(())
    }

    fn name(&mut self) -> Result<String, Stop> {
        let count = self.take(2, "category name length")?;
        let count = count.first_chunk::<2>().copied().unwrap_or_default();
        let count = usize::from(u16::from_le_bytes(count));
        let (units, _) = self.take(2 * count, "category name")?.as_chunks::<2>();
        self.longest_name = self.longest_name.max(count);
        let units = units.iter().map(|&unit| u16::from_le_bytes(unit));
        if char::decode_utf16(units.clone()).any(|c| c.is_err()) {
            self.bad_names += 1;
        }
        let units: Vec<u16> = units.take(MAX_CATEGORY_NAME).collect();
        Ok(String::from_utf16_lossy(&units))
    }

    /// Reads the links found by their signature from `from` on. Each is first read only up to
    /// the next signature, so that links do not share bytes; one with no end there is read
    /// again in full, as the signature may be part of it, while the re-read budget lasts. The
    /// full read is kept if it reaches an end or gets further.
    fn carve(&mut self, from: usize) {
        let (mut unreadable, mut cut) = (0, false);
        let mut next = find_header(self.data, from);
        while let Some(start) = next {
            if self.list.entries.len() == MAX_JUMPLIST_ENTRIES {
                self.list.errors.push(too_many_entries());
                break;
            }
            next = find_header(self.data, start + SIGNATURE_SIZE);
            let rest = self.data.get(start..).unwrap_or_default();
            let window = rest.get(..MAX_LNK_SIZE).unwrap_or(rest);
            let bounded = next.and_then(|next| window.get(..next - start));
            let mut given = bounded.unwrap_or(window);
            let mut link = parse_link(given);
            let ended = link.as_ref().is_ok_and(ShellLink::is_terminated);
            if bounded.is_some() && !ended {
                match self.reread(window) {
                    Some(Some(whole))
                        if whole.is_terminated()
                            || link.as_ref().map_or(true, |link| whole.size > link.size) =>
                    {
                        link = Ok(whole);
                        given = window;
                    }
                    Some(_) => {}
                    None => cut = true,
                }
            }
            let Ok(link) = link else {
                unreadable += 1;
                continue;
            };
            if !self.items.take(&link) {
                self.list.errors.push(too_many_items());
                break;
            }
            self.list.entries.push(CustomEntry {
                category: None,
                link,
                offset: start,
                len: given.len(),
                carved: true,
            });
        }
        if unreadable > 0 {
            let what = format!("{unreadable} link header(s) with no readable link");
            self.list.errors.push(invalid(what));
        }
        if cut {
            let max = (self.data.len() + MAX_JUMPLIST_SIZE) as u64;
            let error = ForensicError::limit_exceeded(
                "JumpList links cut at the next link header (re-read budget)",
                LimitExceeded::ExpandedBytes {
                    would_total: max + 1,
                    max,
                },
            );
            self.list.errors.push(error);
        }
    }

    /// The link at the start of `window`, if there is one. `None` when the budget is spent and
    /// it was not tried.
    fn reread(&mut self, window: &[u8]) -> Option<Option<ShellLink>> {
        if self.rereads_left == 0 {
            return None;
        }
        let link = parse_link(window).ok();
        let cost = match &link {
            Some(link) if link.is_terminated() => link.size,
            link => {
                let read = link.as_ref().map_or(0, |link| link.size);
                window.len().min(read + FAILED_READ_SLACK)
            }
        };
        self.rereads_left = self.rereads_left.saturating_sub(cost);
        Some(link)
    }

    fn take(&mut self, size: usize, what: &str) -> Result<&'d [u8], Stop> {
        let bytes = self
            .data
            .get(self.at..)
            .and_then(|rest| rest.get(..size))
            .ok_or_else(|| self.broken(0, format!("the file ends in the {what}")))?;
        self.at += size;
        Ok(bytes)
    }

    fn u32(&mut self, what: &str) -> Result<u32, Stop> {
        let bytes = self.take(4, what)?;
        Ok(u32::from_le_bytes(
            bytes.first_chunk().copied().unwrap_or_default(),
        ))
    }

    /// A break at the structure that starts `back` bytes before the current one.
    fn broken(&self, back: usize, what: String) -> Stop {
        Stop::Broken(format!("at offset {}: {what}", self.at - back))
    }
}

/// Where the next link header starts, from `from` on.
fn find_header(data: &[u8], from: usize) -> Option<usize> {
    let found = data
        .get(from..)?
        .windows(SIGNATURE_SIZE)
        .position(is_link_header);
    found.map(|at| from + at)
}

/// The link headers in a link, its own aside.
fn headers(link: &[u8]) -> usize {
    let inside = link.get(SIGNATURE_SIZE..).unwrap_or_default();
    inside
        .windows(SIGNATURE_SIZE)
        .filter(|w| is_link_header(w))
        .count()
}
