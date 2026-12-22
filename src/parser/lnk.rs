//! [`LnkParserFactory`]: shortcuts as pipeline records, one per file.

use std::io::Read;

use forensic_rs::dictionary;
use forensic_rs::prelude::*;

use super::find::{Found, Selection, find};
use super::record::{artifact_fields, link_fields, set_anomalies};
use crate::lnk::{LnkAnomaly, MAX_LNK_SIZE, ShellLink, has_trailing_data, parse_link};

/// The ForensicArtifacts definitions with shortcuts at known places.
const DEFINITIONS: &[&str] = &["WindowsUserRecentFiles", "WindowsStartupFolders"];

/// The fields of a `windows.lnk` record.
pub const FIELDS: &[FieldSpec] = &[
    FieldSpec::required(dictionary::EVENT_ACTION, FieldType::Text),
    FieldSpec::required(dictionary::ARTIFACT_PATH, FieldType::Text),
    FieldSpec::required(dictionary::ARTIFACT_LOCATED_BY, FieldType::Text),
    FieldSpec::required(dictionary::FILE_SIZE, FieldType::U64),
    FieldSpec::optional(dictionary::ARTIFACT_DEFINITION, FieldType::Text),
    FieldSpec::optional(dictionary::USER_NAME, FieldType::Text),
    // The target, as the link stores it.
    FieldSpec::optional(dictionary::FILE_PATH, FieldType::Text),
    FieldSpec::optional(dictionary::FILE_NAME, FieldType::Text),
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
    // The raw `DRIVE_*` number of `GetDriveType`: 2 removable, 3 fixed, 4 remote, 5 CD-ROM.
    FieldSpec::optional("lnk.drive_type", FieldType::U64),
    // 8 upper-case hex digits.
    FieldSpec::optional("lnk.volume_serial", FieldType::Text),
    FieldSpec::optional("lnk.volume_label", FieldType::Text),
    FieldSpec::optional("lnk.machine_id", FieldType::Text),
    FieldSpec::optional("lnk.mac_address", FieldType::Text),
    FieldSpec::optional("lnk.anomalies", FieldType::Array),
    // The `.lnk` file's own times, not the target's.
    FieldSpec::optional("lnk.file.created", FieldType::Date),
    FieldSpec::optional("lnk.file.mtime", FieldType::Date),
];

/// Emits one [`ForensicData`] per shortcut, with `event.action = "link-recorded"` and no
/// `@timestamp`: a link does not say when it was made or followed.
///
/// By default every `*.lnk` on the source is read; [`Self::with_folders`] and
/// [`Self::with_files`] narrow that, and given both, their union is read. An empty list is a
/// selection of nothing, not the default. A file that can't be
/// read is one `Err` item; one read only in part is its record and then an `Err`.
pub struct LnkParserFactory {
    descriptor: ParserDescriptor,
    selection: Selection,
}

impl Default for LnkParserFactory {
    fn default() -> Self {
        Self {
            descriptor: ParserDescriptor::new(
                "windows.lnk",
                "Shell links",
                "Windows shortcuts (.lnk): the target, its times and volume, and the arguments",
                env!("CARGO_PKG_VERSION"),
            )
            .with_artifacts(vec![Artifact::from(WindowsArtifacts::LnkFiles)])
            .with_fields(FIELDS),
            selection: Selection::default(),
        }
    }
}

impl LnkParserFactory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads only the `*.lnk` files under these folders of the evidence, recursively.
    pub fn with_folders(mut self, folders: impl IntoIterator<Item = FPathBuf>) -> Self {
        self.selection.add_folders(folders);
        self
    }

    /// Reads these files of the evidence, whatever their names.
    pub fn with_files(mut self, files: impl IntoIterator<Item = FPathBuf>) -> Self {
        self.selection.add_files(files);
        self
    }
}

impl ArtifactParserFactory for LnkParserFactory {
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
                CompactString::const_new("LnkParserFactory"),
            )
        })?;
        let (files, errors) = find(ctx, &self.selection, &[".lnk"], DEFINITIONS)?;
        let store = ctx.provenance_store().clone();
        let host = ctx.host().to_string();
        let acquisition = ctx.acquisition();
        // One file is read each time the pipeline asks for more.
        let records = files.into_iter().flat_map(move |found| {
            let (record, error) = match read(fs.as_ref(), &found) {
                Ok((link, data)) => {
                    let source = store.register_source(SourceKey::Path(found.path.to_string()));
                    let provenance = source.mint(acquisition, Recovery::Allocated);
                    let mut record = ForensicData::new(
                        &host,
                        Artifact::from(WindowsArtifacts::LnkFiles),
                        provenance,
                    );
                    fill(&mut record, fs.as_ref(), &found, &link, &data);
                    (Some(Ok(record)), damage(link.errors, &found))
                }
                Err(e) => (None, Some(e.with_path(found.path))),
            };
            record.into_iter().chain(error.map(Err))
        });
        Ok(ParserRun::pull(errors.into_iter().map(Err).chain(records)))
    }
}

/// The link in the file, and the bytes it was read from.
fn read(fs: &dyn FileSystem, found: &Found) -> ForensicResult<(ShellLink, Vec<u8>)> {
    let mut data = Vec::new();
    // One byte more than a link may have, for `parse_link` to refuse.
    fs.open(found.path.as_path())?
        .take(MAX_LNK_SIZE as u64 + 1)
        .read_to_end(&mut data)?;
    Ok((parse_link(&data)?, data))
}

fn fill(
    record: &mut ForensicData,
    fs: &dyn FileSystem,
    found: &Found,
    link: &ShellLink,
    data: &[u8],
) {
    record.set(dictionary::EVENT_ACTION, "link-recorded");
    artifact_fields(record, found);
    link_fields(record, link);
    if has_trailing_data(link, data) {
        let mut anomalies = vec![LnkAnomaly::TrailingData];
        anomalies.extend(link.anomalies());
        set_anomalies(record, anomalies.iter().map(LnkAnomaly::as_str));
    }
    // The record stands without them, so a filesystem that cannot tell is no error.
    if let Ok(metadata) = fs.metadata(found.path.as_path()) {
        if let Some(time) = metadata.times.created {
            record.set("lnk.file.created", time);
        }
        if let Some(time) = metadata.times.modified {
            record.set("lnk.file.mtime", time);
        }
    }
}

/// Everything the reader could not read of one link, as one error.
fn damage(mut errors: Vec<ForensicError>, found: &Found) -> Option<ForensicError> {
    let error = match errors.len() {
        0 | 1 => errors.pop()?,
        _ => {
            let all: Vec<String> = errors.iter().map(ToString::to_string).collect();
            ForensicError::other("LNK", all.join("; "))
        }
    };
    Some(error.with_path(found.path.clone()))
}
