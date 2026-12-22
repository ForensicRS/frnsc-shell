//! [`JumpListParserFactory`]: Jump Lists as pipeline records, one per entry.

use std::io::Read;

use forensic_rs::dictionary;
use forensic_rs::prelude::*;

use super::find::{Found, Selection, find};
use super::record::{artifact_fields, link_fields, set_anomalies, set_target, set_text};
use crate::jumplist::{Category, DestEntry, MAX_JUMPLIST_SIZE, parse_automatic, parse_custom};
use crate::lnk::{LnkAnomaly, PathSource, ShellLink};

/// The ForensicArtifacts definitions of the two kinds of Jump List.
const DEFINITIONS: &[&str] = &[
    "WindowsUserAutomaticDestinationsJumpLists",
    "WindowsUserCustomDestinationsJumpLists",
];

const AUTOMATIC_SUFFIX: &str = ".automaticdestinations-ms";
const CUSTOM_SUFFIX: &str = ".customdestinations-ms";

/// How a compound file starts.
const CFB_SIGNATURE: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

/// The fields of a `windows.jumplists` record.
pub const FIELDS: &[FieldSpec] = &[
    FieldSpec::required(dictionary::EVENT_ACTION, FieldType::Text),
    FieldSpec::required(dictionary::ARTIFACT_PATH, FieldType::Text),
    FieldSpec::required(dictionary::ARTIFACT_LOCATED_BY, FieldType::Text),
    FieldSpec::required("jumplist.kind", FieldType::Text),
    // The application, from the file's name.
    FieldSpec::optional("jumplist.app_id", FieldType::Text),
    // The last access `DestList` records.
    FieldSpec::optional(dictionary::TIMESTAMP, FieldType::Date),
    FieldSpec::optional("jumplist.entry_number", FieldType::U64),
    FieldSpec::optional("jumplist.pinned", FieldType::Bool),
    FieldSpec::optional("jumplist.access_count", FieldType::U64),
    FieldSpec::optional("jumplist.hostname", FieldType::Text),
    FieldSpec::optional("jumplist.path", FieldType::Text),
    FieldSpec::optional("jumplist.category", FieldType::Text),
    // `signature` for a link carved from a custom list, whose place in it is not known.
    FieldSpec::optional("jumplist.found_by", FieldType::Text),
    FieldSpec::optional(dictionary::ARTIFACT_DEFINITION, FieldType::Text),
    FieldSpec::optional(dictionary::USER_NAME, FieldType::Text),
    // The target, as the link stores it, or else the `DestList` path.
    FieldSpec::optional(dictionary::FILE_PATH, FieldType::Text),
    FieldSpec::optional(dictionary::FILE_NAME, FieldType::Text),
    FieldSpec::optional(dictionary::FILE_SIZE, FieldType::U64),
    FieldSpec::optional(dictionary::FILE_CREATED, FieldType::Date),
    FieldSpec::optional(dictionary::FILE_MODIFIED, FieldType::Date),
    FieldSpec::optional(dictionary::FILE_ACCESSED, FieldType::Date),
    FieldSpec::optional("lnk.path_source", FieldType::Text),
    FieldSpec::optional("lnk.local_path", FieldType::Text),
    FieldSpec::optional("lnk.network_path", FieldType::Text),
    FieldSpec::optional("lnk.idlist_path", FieldType::Text),
    FieldSpec::optional("lnk.relative_path", FieldType::Text),
    FieldSpec::optional("lnk.arguments", FieldType::Text),
    FieldSpec::optional("lnk.working_dir", FieldType::Text),
    FieldSpec::optional("lnk.icon_location", FieldType::Text),
    FieldSpec::optional("lnk.description", FieldType::Text),
    FieldSpec::optional("lnk.drive_type", FieldType::U64),
    FieldSpec::optional("lnk.volume_serial", FieldType::Text),
    FieldSpec::optional("lnk.volume_label", FieldType::Text),
    FieldSpec::optional("lnk.machine_id", FieldType::Text),
    FieldSpec::optional("lnk.mac_address", FieldType::Text),
    // The link's, and `missing_link` or `orphan_link`.
    FieldSpec::optional("lnk.anomalies", FieldType::Array),
];

/// Emits one [`ForensicData`] per Jump List entry. It has an `@timestamp` and
/// `event.action = "file-opened"` when `DestList` gives a last access time, and
/// `"jump-list-entry"` without one otherwise.
///
/// By default every `*.automaticDestinations-ms` and `*.customDestinations-ms` on the source
/// is read; [`Self::with_folders`] and [`Self::with_files`] narrow that, and given both, their
/// union is read. An empty list is a selection of nothing, not the default. What can't be read
/// of a file or an entry is an `Err` item, and the rest goes on.
pub struct JumpListParserFactory {
    descriptor: ParserDescriptor,
    selection: Selection,
}

impl Default for JumpListParserFactory {
    fn default() -> Self {
        Self {
            descriptor: ParserDescriptor::new(
                "windows.jumplists",
                "Jump Lists",
                "Windows Jump Lists: the recent and pinned items of each application",
                env!("CARGO_PKG_VERSION"),
            )
            .with_artifacts(vec![Artifact::from(WindowsArtifacts::JumpLists)])
            .with_fields(FIELDS),
            selection: Selection::default(),
        }
    }
}

impl JumpListParserFactory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads only the Jump Lists under these folders of the evidence, recursively.
    pub fn with_folders(mut self, folders: impl IntoIterator<Item = FPathBuf>) -> Self {
        self.selection.add_folders(folders);
        self
    }

    /// Reads these files of the evidence, whatever their names. One named otherwise is taken
    /// for the kind its content starts as.
    pub fn with_files(mut self, files: impl IntoIterator<Item = FPathBuf>) -> Self {
        self.selection.add_files(files);
        self
    }
}

impl ArtifactParserFactory for JumpListParserFactory {
    fn descriptor(&self) -> &ParserDescriptor {
        &self.descriptor
    }

    fn can_parse(&self, ctx: &ParseContext<'_>) -> bool {
        ctx.vfs().is_some()
    }

    fn open(&self, ctx: &ParseContext<'_>) -> ForensicResult<ParserRun> {
        let fs = ctx.vfs().cloned().ok_or_else(|| {
            ForensicError::missing_data(
                "FileSystem source required",
                CompactString::const_new("JumpListParserFactory"),
            )
        })?;
        let suffixes = [AUTOMATIC_SUFFIX, CUSTOM_SUFFIX];
        let (files, errors) = find(ctx, &self.selection, &suffixes, DEFINITIONS)?;
        let store = ctx.provenance_store().clone();
        let host = ctx.host().to_string();
        let acquisition = ctx.acquisition();
        // One file is read each time the pipeline has had all of the one before.
        let records = files.into_iter().flat_map(move |found| {
            let (list, errors) = match read(fs.as_ref(), &found) {
                Ok(list) => (list.entries, list.errors),
                Err(e) => (Vec::new(), vec![e]),
            };
            let path = found.path.clone();
            let errors = errors
                .into_iter()
                .map(move |e| Err(e.with_path(path.clone())));
            // Registered with the first record: a file that gives none is no source.
            let store = store.clone();
            let mut source = None;
            let host = host.clone();
            let records = list.into_iter().flat_map(move |entry| {
                let (record, error) = match entry {
                    Ok(entry) => {
                        let source = source.get_or_insert_with(|| {
                            store.register_source(SourceKey::Path(found.path.to_string()))
                        });
                        let recovery = match entry.from {
                            From::Custom { carved: true, .. } => Recovery::Carved,
                            _ => Recovery::Allocated,
                        };
                        let provenance = source.mint(acquisition, recovery);
                        let mut record = ForensicData::new(
                            &host,
                            Artifact::from(WindowsArtifacts::JumpLists),
                            provenance,
                        );
                        fill(&mut record, &found, &entry);
                        (Some(Ok(record)), damage(entry, &found))
                    }
                    Err(e) => (None, Some(e.with_path(found.path.clone()))),
                };
                record.into_iter().chain(error.map(Err))
            });
            errors.chain(records)
        });
        Ok(ParserRun::pull(errors.into_iter().map(Err).chain(records)))
    }
}

/// One Jump List, of either kind.
struct JumpList {
    entries: Vec<ForensicResult<Entry>>,
    errors: Vec<ForensicError>,
}

struct Entry {
    /// How the entry's errors name it.
    name: String,
    link: Option<ShellLink>,
    from: From,
}

/// What only one kind of list says of an entry.
enum From {
    Automatic(Option<DestEntry>),
    Custom {
        category: Option<Category>,
        carved: bool,
    },
}

/// The list in the file, of the kind its name says, or else its content.
fn read(fs: &dyn FileSystem, found: &Found) -> ForensicResult<JumpList> {
    let mut data = Vec::new();
    // One byte more than a Jump List may have, for the readers to refuse.
    fs.open(found.path.as_path())?
        .take(MAX_JUMPLIST_SIZE as u64 + 1)
        .read_to_end(&mut data)?;
    let automatic = match named(&found.path) {
        Some((automatic, _)) => automatic,
        None => data.starts_with(&CFB_SIGNATURE),
    };
    if automatic {
        let list = parse_automatic(data)?;
        let entries = list.entries.into_iter().map(|entry| {
            entry.map(|entry| Entry {
                name: entry
                    .stream
                    .map(|stream| format!("stream '{stream}'"))
                    .unwrap_or_default(),
                link: entry.link,
                from: From::Automatic(entry.dest),
            })
        });
        Ok(JumpList {
            entries: entries.collect(),
            errors: list.errors,
        })
    } else {
        let list = parse_custom(&data)?;
        let entries = list.entries.into_iter().enumerate().map(|(index, entry)| {
            Ok(Entry {
                name: format!("entry {}", index + 1),
                link: Some(entry.link),
                from: From::Custom {
                    category: entry.category,
                    carved: entry.carved,
                },
            })
        });
        Ok(JumpList {
            entries: entries.collect(),
            errors: list.errors,
        })
    }
}

/// Whether the name is that of an automatic list, and what comes before its extension, in
/// lower case. `None` for a name of neither kind.
fn named(path: &FPath) -> Option<(bool, String)> {
    let name = path.file_name()?.to_ascii_lowercase();
    [(true, AUTOMATIC_SUFFIX), (false, CUSTOM_SUFFIX)]
        .into_iter()
        .find_map(|(automatic, suffix)| Some((automatic, name.strip_suffix(suffix)?.to_string())))
}

fn fill(record: &mut ForensicData, found: &Found, entry: &Entry) {
    record.set(dictionary::EVENT_ACTION, "jump-list-entry");
    artifact_fields(record, found);
    let app_id = named(&found.path).map(|(_, stem)| stem).filter(|stem| {
        (1..=16).contains(&stem.len()) && stem.bytes().all(|b| b.is_ascii_hexdigit())
    });
    set_text(record, "jumplist.app_id", app_id);
    if let Some(link) = &entry.link {
        link_fields(record, link);
    }
    match &entry.from {
        From::Automatic(dest) => {
            record.set("jumplist.kind", "automatic");
            let lost = match (dest, &entry.link) {
                (None, _) => Some("orphan_link"),
                (Some(_), None) => Some("missing_link"),
                (Some(_), Some(_)) => None,
            };
            if let Some(lost) = lost {
                let own = entry.link.as_ref().map(ShellLink::anomalies);
                let own = own.unwrap_or_default();
                let names = own.iter().map(LnkAnomaly::as_str).chain([lost]);
                set_anomalies(record, names);
            }
            if let Some(dest) = dest {
                dest_fields(record, dest, entry.link.as_ref());
            }
        }
        From::Custom { category, carved } => {
            record.set("jumplist.kind", "custom");
            let category = category.as_ref().and_then(|category| match category {
                Category::Custom(name) => Some(name.clone()),
                Category::Tasks => Some("tasks".to_string()),
                // The system's own lists hold no links.
                Category::Frequent | Category::Recent | Category::Unknown(_) => None,
            });
            set_text(record, "jumplist.category", category);
            if *carved {
                record.set("jumplist.found_by", "signature");
            }
        }
    }
}

fn dest_fields(record: &mut ForensicData, dest: &DestEntry, link: Option<&ShellLink>) {
    record.set("jumplist.entry_number", u64::from(dest.entry_number));
    record.set("jumplist.pinned", dest.pinned);
    if let Some(count) = dest.access_count {
        record.set("jumplist.access_count", u64::from(count));
    }
    set_text(record, "jumplist.hostname", Some(dest.hostname.clone()));
    set_text(record, "jumplist.path", Some(dest.path.clone()));
    if !dest.path.is_empty() && link.and_then(ShellLink::target).is_none() {
        set_target(record, dest.path.clone(), PathSource::DestList);
    }
    if let Some(time) = dest.last_access {
        record.set(dictionary::TIMESTAMP, time);
        record.set(dictionary::EVENT_ACTION, "file-opened");
    }
}

/// Everything the reader could not read of the entry's link, as one error.
fn damage(entry: Entry, found: &Found) -> Option<ForensicError> {
    let errors = entry.link?.errors;
    if errors.is_empty() {
        return None;
    }
    let all: Vec<String> = errors.iter().map(ToString::to_string).collect();
    let what = format!("{}: {}", entry.name, all.join("; "));
    Some(ForensicError::invalid_format("JumpList", what).with_path(found.path.clone()))
}
