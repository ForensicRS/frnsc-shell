//! Which files of the evidence a parser reads.

use std::collections::{BTreeMap, HashMap, HashSet};

use forensic_rs::catalog::{expand, locate_files_in};
use forensic_rs::core::fs::walk::WalkOptions;
use forensic_rs::host_profile::HostProfile;
use forensic_rs::inventory::{
    EntryKind, Inventory, InventoryEntry, InventoryWriter, MemoryInventory,
};
use forensic_rs::prelude::*;
use forensic_rs::traits::vfs::CaseSensitivity;

/// How many folders below a searched one the walk goes into.
const MAX_DEPTH: u32 = 32;

/// What the caller narrowed a parser to. Never narrowed: every matching file on the source.
/// Narrowed to nothing (an empty list): nothing.
#[derive(Debug, Default)]
pub(crate) struct Selection {
    /// Whether the caller selected anything, even an empty list.
    narrowed: bool,
    /// Searched recursively.
    folders: Vec<FPathBuf>,
    /// Read whatever their names.
    files: Vec<FPathBuf>,
}

impl Selection {
    pub(crate) fn add_folders(&mut self, folders: impl IntoIterator<Item = FPathBuf>) {
        self.narrowed = true;
        self.folders.extend(folders);
    }

    pub(crate) fn add_files(&mut self, files: impl IntoIterator<Item = FPathBuf>) {
        self.narrowed = true;
        self.files.extend(files);
    }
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
            Err(e) => {
                debug!("{path}: no metadata: {e}");
                errors.push(e.with_path(path));
            }
        }
    }

    // The folders to search, and the key of each.
    let mut roots = Vec::new();
    if !selection.narrowed {
        roots.push((FPathBuf::new(), String::new()));
    }
    let mut listed = HashSet::new();
    for folder in &selection.folders {
        let path = tidy(folder);
        let root = key(path.as_str());
        if !listed.insert(root.clone()) {
            continue;
        }
        // The root of the source is always there, and not every filesystem can say so.
        if path.as_path().as_str().is_empty() {
            roots.push((path, root));
            continue;
        }
        match fs.metadata(path.as_path()) {
            Ok(m) if m.file_type == VFileType::Directory => roots.push((path, root)),
            Ok(_) => errors.push(wrong_kind("a file, not a folder", path)),
            Err(e) => {
                debug!("{path}: no metadata: {e}");
                errors.push(e.with_path(path));
            }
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
                if roots.iter().any(|(_, root)| under(&this, root)) && !claimed.contains(&this) {
                    searched.push(FPathBuf::from(entry.path));
                }
            }
        }
        _ => {
            let options = WalkOptions::default()
                .with_max_depth(Some(MAX_DEPTH))
                .with_skip_errors(false);
            // Folders that overlap meet the same problems.
            let mut walked = HashSet::new();
            // The folders some walk stopped at, by key.
            let mut too_deep = BTreeMap::new();
            for (path, root) in &roots {
                let deepest = depth(root) + MAX_DEPTH as usize;
                let mut taken = Vec::new();
                // The folder the walk has just gone into: the root, to begin with.
                let mut opened = Some(path.clone());
                for entry in fs.walk(path.as_path(), &options) {
                    let folder = opened.take();
                    match entry {
                        Ok(e) if e.file_type == VFileType::File && wanted(e.path.as_path()) => {
                            let this = key(e.path.as_str());
                            if !claimed.contains(&this) {
                                taken.push(this);
                                searched.push(e.path);
                            }
                        }
                        Ok(e) if e.file_type == VFileType::Directory => {
                            let this = key(e.path.as_str());
                            if depth(&this) > deepest {
                                too_deep.insert(this, e.path);
                            } else {
                                opened = Some(e.path);
                            }
                        }
                        Ok(_) => {}
                        Err(e) => {
                            let e = locate_error(fs.as_ref(), folder, e);
                            // Without a path, two errors that read alike may be about two
                            // folders: better to report one twice than to lose one.
                            if e.path().is_none() || walked.insert(e.to_string()) {
                                errors.push(e);
                            }
                        }
                    }
                }
                // Only now: names that differ in case within one folder are different files.
                claimed.extend(taken);
            }
            // One folder's walk may stop where the walk of another, further down, goes on.
            for (this, path) in too_deep {
                let listed = roots.iter().any(|(_, root)| {
                    under(&this, root) && depth(&this) <= depth(root) + MAX_DEPTH as usize
                });
                if !listed {
                    let error = ForensicError::limit_exceeded(
                        "folder not searched",
                        LimitExceeded::NestingDepth {
                            at: MAX_DEPTH + 1,
                            max: MAX_DEPTH,
                        },
                    );
                    errors.push(error.with_path(path));
                }
            }
        }
    }

    let located = locations(ctx, definitions, &searched, fs.case_sensitivity(), &key)?;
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

/// Which of `paths` are at a location one of `definitions` names, with the first that does. Only
/// the paths are looked at: the filesystem is not read again.
fn locations(
    ctx: &ParseContext<'_>,
    definitions: &[&'static str],
    paths: &[FPathBuf],
    case: CaseSensitivity,
    key: &dyn Fn(&str) -> String,
) -> ForensicResult<HashMap<String, &'static str>> {
    let Some(catalog) = ctx.sources().catalog() else {
        return Ok(HashMap::new());
    };
    if paths.is_empty() {
        return Ok(HashMap::new());
    }
    let unknown = HostProfile::default();
    let host = ctx.host_profile().unwrap_or(&unknown);
    let expansions: Vec<_> = definitions
        .iter()
        .filter_map(|&name| {
            let definition = catalog.get(name)?;
            let expansion = expand(definition, catalog.as_ref(), host, Os::Windows);
            // A location that could not be worked out costs a label only: the files are
            // searched for by name anyway.
            for unresolved in &expansion.unresolved {
                debug!("{name}: not located: {}", unresolved.reason);
            }
            Some((Text::Borrowed(name), expansion))
        })
        .collect();
    let mut inventory = MemoryInventory::new();
    for path in paths {
        inventory.write(&InventoryEntry {
            path: path.to_string(),
            kind: EntryKind::File,
            size: None,
            attributes: 0,
            format: None,
            format_score: None,
            link_target: None,
        })?;
    }
    let inventory: &dyn Inventory = &inventory;
    Ok(locate_files_in(expansions, inventory, case)
        .files
        .into_iter()
        .filter(|file| file.found_by == FoundBy::Location)
        .filter_map(|file| {
            let name = definitions.iter().find(|name| **name == file.definition)?;
            Some((key(file.path.as_str()), *name))
        })
        .collect())
}

/// `error` with the folder it is about, if it names none and listing `folder` fails the same way.
/// The walk does not say which folder failed, so it is asked again.
fn locate_error(
    fs: &dyn FileSystem,
    folder: Option<FPathBuf>,
    error: ForensicError,
) -> ForensicError {
    let Some(folder) = folder.filter(|_| error.path().is_none()) else {
        return error;
    };
    match fs.read_dir(folder.as_path()) {
        Err(again) if again.to_string() == error.to_string() => error.with_path(folder),
        _ => error,
    }
}

/// Whether the path of key `this` is below the folder of key `root`.
fn under(this: &str, root: &str) -> bool {
    root.is_empty()
        || this
            .strip_prefix(root)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// How many components a key has.
fn depth(key: &str) -> usize {
    key.split('/').filter(|s| !s.is_empty()).count()
}

/// `path` with one kind of separator, none at its end and no leading `./`; the source's root,
/// written `.`, is empty.
fn tidy(path: &FPathBuf) -> FPathBuf {
    let path = path.to_string().replace('\\', "/");
    let mut rest = path.as_str();
    while let Some(after) = rest.strip_prefix("./") {
        rest = after.trim_start_matches('/');
    }
    let trimmed = rest.trim_end_matches('/');
    if trimmed == "." {
        FPathBuf::from("")
    } else if trimmed.is_empty() && rest.starts_with('/') {
        FPathBuf::from("/")
    } else {
        FPathBuf::from(trimmed)
    }
}

fn wrong_kind(what: &str, path: FPathBuf) -> ForensicError {
    ForensicError::other("frnsc-shell", what.to_string()).with_path(path)
}
