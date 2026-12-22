//! Which files of the evidence a parser reads.

use std::collections::{BTreeMap, HashMap, HashSet};

use forensic_rs::core::fs::walk::WalkOptions;
use forensic_rs::inventory::EntryKind;
use forensic_rs::prelude::*;
use forensic_rs::traits::vfs::CaseSensitivity;

/// How many folders below a searched one the walk goes into.
const MAX_DEPTH: u32 = 32;

/// What the caller narrowed a parser to. Both empty: every matching file on the source.
#[derive(Debug, Default)]
pub(crate) struct Selection {
    /// Searched recursively.
    pub(crate) folders: Vec<FPathBuf>,
    /// Read whatever their names.
    pub(crate) files: Vec<FPathBuf>,
}

/// One file to read, and how it was found.
#[derive(Debug)]
pub(crate) struct Found {
    pub(crate) path: FPathBuf,
    /// The value of `artifact.located_by`.
    pub(crate) located_by: &'static str,
    /// The catalog definition with a location that names this file.
    pub(crate) definition: Option<&'static str>,
}

/// The files of `selection`, sorted by path, each once, and what got in the way of listing them.
/// Searched files are those ending in one of `suffixes` (lower case; any case matches).
/// `Err` only without a filesystem.
pub(crate) fn find(
    ctx: &ParseContext<'_>,
    selection: &Selection,
    suffixes: &[&str],
    definitions: &[&'static str],
) -> ForensicResult<(Vec<Found>, Vec<ForensicError>)> {
    let fs = ctx.vfs().ok_or_else(|| {
        ForensicError::missing_data(
            "FileSystem source required",
            CompactString::const_new("frnsc-shell"),
        )
    })?;
    let sensitive = fs.case_sensitivity() == CaseSensitivity::Sensitive;
    // What two spellings of one path have in common.
    let key = |path: &str| {
        let path = path.replace('\\', "/");
        let path = path.trim_matches('/');
        if sensitive {
            path.to_string()
        } else {
            path.to_lowercase()
        }
    };
    let wanted = |path: &FPath| {
        path.file_name().is_some_and(|name| {
            let name = name.to_ascii_lowercase();
            suffixes.iter().any(|suffix| name.ends_with(suffix))
        })
    };
    let mut found = BTreeMap::new();
    let mut errors = Vec::new();
    // The files already taken.
    let mut claimed = HashSet::new();

    let mut named = HashSet::new();
    for file in &selection.files {
        let path = tidy(file);
        if !named.insert(key(path.as_str())) {
            continue;
        }
        match fs.metadata(path.as_path()) {
            Ok(m) if m.file_type == VFileType::Directory => {
                errors.push(wrong_kind("a folder, not a file", path));
            }
            Ok(_) => {
                claimed.insert(key(path.as_str()));
                found.insert(path, "caller");
            }
            Err(e) => errors.push(e.with_path(path)),
        }
    }

    // The folders to search, and the key of each.
    let mut roots = Vec::new();
    if selection.folders.is_empty() && selection.files.is_empty() {
        roots.push((FPathBuf::new(), String::new()));
    }
    let mut listed = HashSet::new();
    for folder in &selection.folders {
        let path = tidy(folder);
        let root = key(path.as_str());
        if !listed.insert(root.clone()) {
            continue;
        }
        match fs.metadata(path.as_path()) {
            Ok(m) if m.file_type == VFileType::Directory => roots.push((path, root)),
            Ok(_) => errors.push(wrong_kind("a file, not a folder", path)),
            Err(e) => errors.push(e.with_path(path)),
        }
    }

    let mut searched = Vec::new();
    match ctx.sources().inventory() {
        Some(inventory) if !roots.is_empty() => {
            for entry in inventory.entries() {
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(e) => {
                        errors.push(e);
                        continue;
                    }
                };
                if entry.kind != EntryKind::File || !wanted(entry.path()) {
                    continue;
                }
                let this = key(&entry.path);
                let inside = |root: &String| {
                    root.is_empty()
                        || this
                            .strip_prefix(root.as_str())
                            .is_some_and(|rest| rest.starts_with('/'))
                };
                if roots.iter().any(|(_, root)| inside(root)) && !claimed.contains(&this) {
                    searched.push(FPathBuf::from(entry.path));
                }
            }
        }
        _ => {
            let options = WalkOptions::default()
                .with_max_depth(Some(MAX_DEPTH))
                .with_skip_errors(false);
            for (path, root) in &roots {
                let depth = |key: &str| key.split('/').filter(|s| !s.is_empty()).count();
                let deepest = depth(root) + MAX_DEPTH as usize;
                let mut taken = Vec::new();
                for entry in fs.walk(path.as_path(), &options) {
                    match entry {
                        Ok(e) if e.file_type == VFileType::File && wanted(e.path.as_path()) => {
                            let this = key(e.path.as_str());
                            if !claimed.contains(&this) {
                                taken.push(this);
                                searched.push(e.path);
                            }
                        }
                        Ok(e)
                            if e.file_type == VFileType::Directory
                                && depth(&key(e.path.as_str())) > deepest =>
                        {
                            let what = "not searched: more than 32 folders deep";
                            errors.push(wrong_kind(what, e.path));
                        }
                        Ok(_) => {}
                        Err(e) => errors.push(e),
                    }
                }
                // Only now: names that differ in case within one folder are different files.
                claimed.extend(taken);
            }
        }
    }

    let located = if searched.is_empty() {
        HashMap::new()
    } else {
        locations(ctx, definitions, &key, &mut errors)
    };
    for path in searched {
        found.entry(path).or_insert("file_name");
    }
    let found = found
        .into_iter()
        .map(|(path, how)| {
            let definition = (how != "caller")
                .then(|| located.get(&key(path.as_str())).copied())
                .flatten();
            Found {
                path,
                located_by: definition.map_or(how, |_| FoundBy::Location.as_str()),
                definition,
            }
        })
        .collect();
    Ok((found, errors))
}

/// The files at a location one of `definitions` names, with the first that does. Asked one at a
/// time, so that each file is known by its own definition.
fn locations(
    ctx: &ParseContext<'_>,
    definitions: &[&'static str],
    key: &dyn Fn(&str) -> String,
    errors: &mut Vec<ForensicError>,
) -> HashMap<String, &'static str> {
    let mut located = HashMap::new();
    let Some(catalog) = ctx.sources().catalog() else {
        return located;
    };
    let mut reported: HashSet<String> = errors.iter().map(ToString::to_string).collect();
    for &definition in definitions {
        if catalog.get(definition).is_none() {
            continue;
        }
        let files = match ctx.locate_artifact_files(&[definition]) {
            Ok(files) => files,
            Err(e) => {
                errors.push(e);
                continue;
            }
        };
        // A location that could not be worked out costs a label only: the files are searched
        // for by name anyway.
        for unresolved in &files.unresolved {
            debug!("{definition}: not located: {}", unresolved.reason);
        }
        errors.extend(
            files
                .errors
                .into_iter()
                .filter(|e| reported.insert(e.to_string())),
        );
        for file in files.files {
            if file.found_by == FoundBy::Location {
                located.entry(key(file.path.as_str())).or_insert(definition);
            }
        }
    }
    located
}

/// `path` with one kind of separator and none at its end.
fn tidy(path: &FPathBuf) -> FPathBuf {
    let path = path.to_string().replace('\\', "/");
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() && !path.is_empty() {
        FPathBuf::from("/")
    } else {
        FPathBuf::from(trimmed)
    }
}

fn wrong_kind(what: &str, path: FPathBuf) -> ForensicError {
    ForensicError::other("frnsc-shell", what.to_string()).with_path(path)
}
