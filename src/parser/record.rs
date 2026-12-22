//! The record fields both parsers fill.

use forensic_rs::dictionary;
use forensic_rs::err::ErrorKind;
use forensic_rs::prelude::*;

use super::find::Found;
use crate::error::{in_file, in_part};
use crate::lnk::{LnkAnomaly, PathSource, ShellLink, has_trailing_data};

/// Where the record comes from: the artifact's path, how it was found and whose profile it is in.
pub(super) fn artifact_fields(data: &mut ForensicData, found: &Found) {
    let path = found.path.to_string();
    if let Some(user) = profile(&path) {
        data.set(dictionary::USER_NAME, user.to_string());
    }
    data.set(dictionary::ARTIFACT_PATH, path);
    data.set(dictionary::ARTIFACT_LOCATED_BY, found.located_by);
    if let Some(definition) = found.definition {
        data.set(dictionary::ARTIFACT_DEFINITION, definition);
    }
}

/// The `<name>` of a path under `Users/<name>/`.
fn profile(path: &str) -> Option<&str> {
    let mut parts = path.split(['/', '\\']).filter(|part| !part.is_empty());
    parts.find(|part| part.eq_ignore_ascii_case("users"))?;
    let name = parts.next()?;
    // Something has to be inside the profile.
    parts.next()?;
    Some(name)
}

/// What the link says about its target. Times and values that are not set are left out.
pub(crate) fn link_fields(data: &mut ForensicData, link: &ShellLink) {
    if let Some((path, source)) = link.target() {
        set_target(data, path, source);
    }
    let header = &link.header;
    data.set(dictionary::FILE_SIZE, u64::from(header.file_size));
    for (field, time) in [
        (dictionary::FILE_CREATED, header.created),
        (dictionary::FILE_MODIFIED, header.modified),
        (dictionary::FILE_ACCESSED, header.accessed),
    ] {
        if let Some(time) = time {
            data.set(field, time);
        }
    }

    set_text(data, "lnk.local_path", link.local_path());
    set_text(data, "lnk.network_path", link.network_path());
    // A cut list ends before the target.
    let list = link.id_list.as_ref().filter(|list| list.error.is_none());
    set_text(data, "lnk.idlist_path", list.and_then(|list| list.path()));
    let strings = &link.strings;
    set_text(data, "lnk.relative_path", strings.relative_path.clone());
    set_text(data, "lnk.arguments", strings.arguments.clone());
    set_text(data, "lnk.working_dir", strings.working_dir.clone());
    set_text(data, "lnk.icon_location", strings.icon_location.clone());
    set_text(data, "lnk.description", strings.name.clone());

    if let Some(info) = &link.link_info {
        if let Some(drive_type) = info.drive_type {
            data.set("lnk.drive_type", u64::from(drive_type));
        }
        if let Some(serial) = info.volume_serial {
            data.set("lnk.volume_serial", format!("{serial:08X}"));
        }
        set_text(data, "lnk.volume_label", info.volume_label.clone());
    }
    if let Some(tracker) = &link.extra.tracker {
        set_text(data, "lnk.machine_id", Some(tracker.machine_id.clone()));
        set_text(data, "lnk.mac_address", tracker.mac_address());
    }
    set_anomalies(data, link.anomalies().iter().map(LnkAnomaly::as_str));
}

/// `lnk.anomalies` again, with `trailing_data`, for a link that does not fill its file. The
/// file is `data`.
pub(crate) fn trailing_data(record: &mut ForensicData, link: &ShellLink, data: &[u8]) {
    if has_trailing_data(link, data) {
        let mut anomalies = vec![LnkAnomaly::TrailingData];
        anomalies.extend(link.anomalies());
        set_anomalies(record, anomalies.iter().map(LnkAnomaly::as_str));
    }
}

/// `file.path`, `file.name` and where they were taken from.
pub(super) fn set_target(data: &mut ForensicData, path: String, source: PathSource) {
    let name = path.trim_end_matches('\\').rsplit(['\\', '/']).next();
    set_text(data, dictionary::FILE_NAME, name.map(str::to_string));
    set_text(data, dictionary::FILE_PATH, Some(path));
    data.set("lnk.path_source", source.as_str());
}

/// Everything the reader could not read of one link, each error with its file and, when the file
/// has several links, `name`. A limit of ours is an error of its own, so that it does not pass for
/// damage; the rest is one error, which keeps its kind if it is alone.
pub(super) fn damage(
    artifact: &'static str,
    errors: Vec<ForensicError>,
    found: &Found,
    name: Option<&str>,
) -> Vec<ForensicError> {
    let (limits, mut damage): (Vec<_>, Vec<_>) = errors
        .into_iter()
        .partition(|error| error.kind() == ErrorKind::LimitExceeded);
    let named = |error| match name {
        Some(name) => in_part(error, name),
        None => error,
    };
    let joined = if damage.len() > 1 {
        let all: Vec<String> = damage.iter().map(ToString::to_string).collect();
        let all = all.join("; ");
        let what = match name {
            Some(name) => format!("{name}: {all}"),
            None => all,
        };
        Some(ForensicError::other(artifact, what))
    } else {
        damage.pop().map(named)
    };
    joined
        .into_iter()
        .chain(limits.into_iter().map(named))
        .map(|error| in_file(error, &found.path))
        .collect()
}

/// `lnk.anomalies`, absent when there are none.
pub(super) fn set_anomalies(
    data: &mut ForensicData,
    anomalies: impl IntoIterator<Item = &'static str>,
) {
    let mut names = anomalies.into_iter().map(Text::Borrowed).peekable();
    if names.peek().is_some() {
        data.insert(
            Text::Borrowed("lnk.anomalies"),
            Field::Array(names.collect()),
        );
    }
}

pub(super) fn set_text(data: &mut ForensicData, field: &'static str, value: Option<String>) {
    if let Some(value) = value.filter(|value| !value.is_empty()) {
        data.set(field, value);
    }
}
