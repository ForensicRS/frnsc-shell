//! `*.customDestinations-ms`: the lists an application builds itself. A header with a count,
//! then categories, each ended by a footer and holding links one after the other, each behind
//! the link class GUID (libyal dtformats, "Jump lists format").

use forensic_rs::prelude::*;

use super::{ARTIFACT, MAX_JUMPLIST_ENTRIES, MAX_JUMPLIST_SIZE, invalid, too_many_entries};
use crate::lnk::{LINK_CLSID, MAX_LNK_SIZE, ShellLink, is_link_header, parse_link};

const HEADER_SIZE: usize = 12;
const VERSION: u32 = 2;
const FOOTER: u32 = 0xBABF_FBAB;
/// The bytes [is_link_header] looks at.
const SIGNATURE_SIZE: usize = 20;
/// The most UTF-16 units kept of a category name. Each entry holds a copy of it, so a long
/// one would otherwise take memory many times the file's size.
const MAX_CATEGORY_NAME: usize = 260;

/// A category of a custom destinations list.
#[derive(Clone, Debug, PartialEq, Eq)]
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
pub struct CustomEntry {
    /// `None` for a carved link: where it belonged is not known.
    pub category: Option<Category>,
    pub link: ShellLink,
    /// Found by its header signature, not by walking the file's structure.
    pub carved: bool,
}

/// A decoded `*.customDestinations-ms` file.
#[derive(Debug)]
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
    let (Ok(version), Ok(count), Ok(_)) = (r.read_u32_le(), r.read_u32_le(), r.read_u32_le())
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
        cut_names: 0,
        list: CustomDestinations {
            categories: Vec::new(),
            entries: Vec::new(),
            errors: Vec::new(),
        },
    };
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
        Ok(()) => walk.hidden += walk.hidden_in_last,
    }
    if walk.hidden > 0 {
        let what = format!(
            "{} link header(s) inside other links, not read",
            walk.hidden
        );
        walk.list.errors.push(invalid(what));
    }
    if walk.cut_names > 0 {
        let what = format!(
            "{} category name(s) cut to {MAX_CATEGORY_NAME} characters",
            walk.cut_names
        );
        walk.list.errors.push(invalid(what));
    }
    Ok(walk.list)
}

/// Why the structure was not walked to the end.
enum Stop {
    Broken(String),
    /// [MAX_JUMPLIST_ENTRIES] entries or categories were read.
    Full,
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
    cut_names: usize,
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
        let link = parse_link(rest.get(..MAX_LNK_SIZE).unwrap_or(rest))
            .map_err(|error| self.broken(0, error.to_string()))?;
        let size = link.size;
        let ended = link.is_terminated();
        self.hidden += self.hidden_in_last;
        self.hidden_in_last = headers(rest.get(..size).unwrap_or(rest));
        self.last_link = Some(start);
        self.list.entries.push(CustomEntry {
            category: Some(category.clone()),
            link,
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
        if count > MAX_CATEGORY_NAME {
            self.cut_names += 1;
        }
        let units = units.iter().take(MAX_CATEGORY_NAME);
        let units: Vec<u16> = units.map(|&unit| u16::from_le_bytes(unit)).collect();
        Ok(String::from_utf16_lossy(&units))
    }

    /// Reads the links found by their signature from `from` on. Each is read only up to the
    /// next signature: links that shared bytes could cost time and memory many times the
    /// file's size.
    fn carve(&mut self, from: usize) {
        let mut unreadable = 0;
        let mut next = find_header(self.data, from);
        while let Some(start) = next {
            if self.list.entries.len() == MAX_JUMPLIST_ENTRIES {
                self.list.errors.push(too_many_entries());
                break;
            }
            next = find_header(self.data, start + SIGNATURE_SIZE);
            let end = next.unwrap_or(self.data.len()).min(start + MAX_LNK_SIZE);
            match parse_link(self.data.get(start..end).unwrap_or_default()) {
                Ok(link) => self.list.entries.push(CustomEntry {
                    category: None,
                    link,
                    carved: true,
                }),
                Err(_) => unreadable += 1,
            }
        }
        if unreadable > 0 {
            let what = format!("{unreadable} link header(s) with no readable link");
            self.list.errors.push(invalid(what));
        }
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
