//! [`JumpListParserFactory`]: Jump Lists as pipeline records, one per entry.

use std::io::Read;

use forensic_rs::dictionary;
use forensic_rs::prelude::*;

use super::find::{Found, Selection, find};
use super::record::{artifact_fields, damage, link_fields, set_anomalies, set_target, set_text};
use crate::error::in_file;
use crate::jumplist::{
    AutomaticEntry, Category, DEFAULT_MAX_STORAGES, DestEntry, MAX_JUMPLIST_SIZE, NoLink,
    parse_automatic_with_max_storages, parse_custom,
};
use crate::lnk::{LnkAnomaly, PathSource, ShellLink};

/// The ForensicArtifacts definitions of the two kinds of Jump List.
const DEFINITIONS: &[&str] = &[
    "WindowsUserAutomaticDestinationsJumpLists",
    "WindowsUserCustomDestinationsJumpLists",
];

const AUTOMATIC_SUFFIX: &str = ".automaticdestinations-ms";
const CUSTOM_SUFFIX: &str = ".customdestinations-ms";

/// How a compound file starts.
pub(crate) const CFB_SIGNATURE: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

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
    // `custom`, a category the application named, or `tasks`, its built-in list.
    FieldSpec::optional("jumplist.category_type", FieldType::Text),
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
    // The link's, and `missing_link`, `unreadable_link`, `repeated_entry` or `orphan_link`.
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
///
/// The requirements of its descriptor (the two kinds of Jump List at their normal places) are
/// what a plan can lock, not the limit of an ordinary run.
pub struct JumpListParserFactory {
    descriptor: ParserDescriptor,
    selection: Selection,
    max_storages: usize,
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
            .with_requirements(
                DEFINITIONS
                    .iter()
                    .map(|name| Requirement::Artifact(ArtifactRef::from_static(name)))
                    .collect::<Vec<_>>(),
            )
            .with_fields(FIELDS),
            selection: Selection::default(),
            max_storages: DEFAULT_MAX_STORAGES,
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

    /// Reads automatic lists with up to `max_storages` storages, instead of 2. A raised number
    /// costs memory: see [parse_automatic_with_max_storages](crate::parse_automatic_with_max_storages).
    pub fn with_max_storages(mut self, max_storages: usize) -> Self {
        self.max_storages = max_storages;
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
        let max_storages = self.max_storages;
        // One file is read each time the pipeline has had all of the one before.
        let records = files.into_iter().flat_map(move |found| {
            let (list, errors) = match read(fs.as_ref(), &found.path, max_storages) {
                Ok(list) => (list.entries, list.errors),
                Err(e) => (Vec::new(), vec![e]),
            };
            let path = found.path.clone();
            let errors = errors.into_iter().map(move |e| Err(in_file(e, &path)));
            // Registered with the first record: a file that gives none is no source.
            let store = store.clone();
            let mut source = None;
            let host = host.clone();
            let records = list.into_iter().flat_map(move |entry| {
                let (record, errors) = match entry {
                    Ok(entry) => {
                        let source = source.get_or_insert_with(|| {
                            store.register_source(SourceKey::Path(found.path.to_string()))
                        });
                        let recovery = match entry.origin {
                            Origin::Custom { carved: true, .. } => Recovery::Carved,
                            _ => Recovery::Allocated,
                        };
                        let provenance = source.mint(acquisition, recovery);
                        let mut record = ForensicData::new(
                            &host,
                            Artifact::from(WindowsArtifacts::JumpLists),
                            provenance,
                        );
                        fill(&mut record, &found, &entry);
                        let errors = entry.link.map(|link| link.errors).unwrap_or_default();
                        let errors = damage("JumpList", errors, &found, Some(&entry.name));
                        (Some(Ok(record)), errors)
                    }
                    Err(e) => (None, vec![in_file(e, &found.path)]),
                };
                record.into_iter().chain(errors.into_iter().map(Err))
            });
            errors.chain(records)
        });
        Ok(ParserRun::pull(errors.into_iter().map(Err).chain(records)))
    }
}

/// One Jump List, of either kind.
pub(crate) struct JumpList {
    pub(crate) entries: Vec<ForensicResult<Entry>>,
    pub(crate) errors: Vec<ForensicError>,
}

pub(crate) struct Entry {
    /// How the entry's errors name it.
    name: String,
    pub(crate) link: Option<ShellLink>,
    origin: Origin,
}

/// What only one kind of list says of an entry.
enum Origin {
    Automatic {
        dest: Option<DestEntry>,
        /// The anomaly of an entry and a link that are not paired.
        unpaired: Option<&'static str>,
    },
    Custom {
        category: Option<Category>,
        carved: bool,
    },
}

/// The list in the file.
fn read(fs: &dyn FileSystem, path: &FPathBuf, max_storages: usize) -> ForensicResult<JumpList> {
    decode(load(fs, path)?, path, max_storages)
}

/// The file's bytes, one more than a Jump List may have at most.
pub(crate) fn load(fs: &dyn FileSystem, path: &FPathBuf) -> ForensicResult<Vec<u8>> {
    let mut data = Vec::new();
    // One byte more than a Jump List may have, for the readers to refuse.
    fs.open(path.as_path())?
        .take(MAX_JUMPLIST_SIZE as u64 + 1)
        .read_to_end(&mut data)?;
    Ok(data)
}

/// The list in `data`, of the kind the file's name says, or else its content.
pub(crate) fn decode(
    data: Vec<u8>,
    path: &FPathBuf,
    max_storages: usize,
) -> ForensicResult<JumpList> {
    let automatic = match named(path) {
        Some((automatic, _)) => automatic,
        None => data.starts_with(&CFB_SIGNATURE),
    };
    if automatic {
        let list = parse_automatic_with_max_storages(data, max_storages)?;
        let complete = list.dest_list_complete;
        let entries = list.entries.into_iter().map(move |entry| {
            entry.map(|entry| Entry {
                name: entry
                    .stream
                    .as_ref()
                    .map(|stream| format!("stream '{stream}'"))
                    .unwrap_or_default(),
                origin: Origin::Automatic {
                    unpaired: unpaired(&entry, complete),
                    dest: entry.dest,
                },
                link: entry.link,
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
                origin: Origin::Custom {
                    category: entry.category,
                    carved: entry.carved,
                },
            })
        });
        let mut errors = list.errors;
        errors.extend(unknown_categories(&list.categories));
        Ok(JumpList {
            entries: entries.collect(),
            errors,
        })
    }
}

/// The anomaly of a `DestList` entry without its link, or a link without its entry.
fn unpaired(entry: &AutomaticEntry, dest_list_complete: bool) -> Option<&'static str> {
    match entry.no_link {
        Some(NoLink::NoStream) => Some("missing_link"),
        Some(NoLink::Unreadable) => Some("unreadable_link"),
        Some(NoLink::Repeated) => Some("repeated_entry"),
        Some(NoLink::OverBudget) => None,
        None => (entry.dest.is_none() && dest_list_complete).then_some("orphan_link"),
    }
}

/// A known category identifier seen in 17 lists of an evidence run, always without entries. Its
/// meaning is undocumented; that it is harmless is an inference.
const EMPTY_CATEGORY: u32 = u32::MAX;

/// An error for the categories of a kind that is not known, which hold nothing to make a record
/// of.
pub(crate) fn unknown_categories(categories: &[Category]) -> Option<ForensicError> {
    let mut unknown = categories.iter().filter_map(|category| match category {
        Category::Unknown(identifier) if *identifier != EMPTY_CATEGORY => Some(*identifier),
        _ => None,
    });
    let first = unknown.next()?;
    let what = format!(
        "{} category(ies) with an unknown identifier, the first {first}",
        1 + unknown.count()
    );
    Some(ForensicError::invalid_format("JumpList", what))
}

/// The application a list is of, which its file name says.
pub(crate) fn app_id(path: &FPath) -> Option<String> {
    let (_, stem) = named(path)?;
    let hex = (1..=16).contains(&stem.len()) && stem.bytes().all(|b| b.is_ascii_hexdigit());
    hex.then_some(stem)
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
    set_text(record, "jumplist.app_id", app_id(&found.path));
    entry_fields(record, entry);
}

/// What the list and the link say of an entry, wherever the list is.
pub(crate) fn entry_fields(record: &mut ForensicData, entry: &Entry) {
    if let Some(link) = &entry.link {
        link_fields(record, link);
    }
    match &entry.origin {
        Origin::Automatic { dest, unpaired } => {
            record.set("jumplist.kind", "automatic");
            if let Some(unpaired) = *unpaired {
                let own = entry.link.as_ref().map(ShellLink::anomalies);
                let own = own.unwrap_or_default();
                let names = own.iter().map(LnkAnomaly::as_str).chain([unpaired]);
                set_anomalies(record, names);
            }
            if let Some(dest) = dest {
                dest_fields(record, dest, entry.link.as_ref());
            }
        }
        Origin::Custom { category, carved } => {
            record.set("jumplist.kind", "custom");
            // An application may name its own category `tasks`, so the type is told apart.
            match category {
                Some(Category::Custom(name)) => {
                    record.set("jumplist.category_type", "custom");
                    set_text(record, "jumplist.category", Some(name.clone()));
                }
                Some(Category::Tasks) => {
                    record.set("jumplist.category_type", "tasks");
                    record.set("jumplist.category", "tasks");
                }
                // The system's own lists hold no links.
                Some(Category::Frequent | Category::Recent | Category::Unknown(_)) | None => {}
            }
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
