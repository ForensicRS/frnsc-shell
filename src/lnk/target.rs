//! What a link points at, and what looks wrong about how it says so.

use super::ShellLink;
use crate::item::ShellItem;

/// The shortest run of blank or control characters in the arguments that counts as padding.
const PADDING: usize = 32;

/// Where a target path was taken from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PathSource {
    LocalPath,
    NetworkPath,
    IdList,
    Environment,
    RelativePath,
    /// The `DestList` of a Jump List.
    DestList,
}

impl PathSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            PathSource::LocalPath => "local_path",
            PathSource::NetworkPath => "network_path",
            PathSource::IdList => "idlist",
            PathSource::Environment => "environment",
            PathSource::RelativePath => "relative_path",
            PathSource::DestList => "destlist",
        }
    }
}

/// Something about a link worth an analyst's look. A fact, not a verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LnkAnomaly {
    /// Bytes after the terminal extra data block; see [has_trailing_data].
    TrailingData,
    /// `LinkInfo` and the ID list name different targets.
    TargetMismatch,
    /// A long run of blank or control characters in the arguments, which hides what follows it
    /// from the Properties dialog.
    ArgumentsPadded,
    /// The droid differs from the birth droid: the target moved since it was first tracked.
    DroidChanged,
}

impl LnkAnomaly {
    pub fn as_str(&self) -> &'static str {
        match self {
            LnkAnomaly::TrailingData => "trailing_data",
            LnkAnomaly::TargetMismatch => "target_mismatch",
            LnkAnomaly::ArgumentsPadded => "arguments_padded",
            LnkAnomaly::DroidChanged => "droid_changed",
        }
    }
}

/// Whether `data`, a whole `.lnk` file, goes on after the link. False when the link's end was
/// not reached: what follows a damaged structure is already in [ShellLink::errors].
pub fn has_trailing_data(link: &ShellLink, data: &[u8]) -> bool {
    link.terminated && data.len() > link.size
}

impl ShellLink {
    /// The target's path, from the first source that has one, and which it was.
    pub fn target(&self) -> Option<(String, PathSource)> {
        let from = |path: Option<String>, source| {
            path.filter(|path| !path.is_empty())
                .map(|path| (path, source))
        };
        from(self.local_path(), PathSource::LocalPath)
            .or_else(|| from(self.network_path(), PathSource::NetworkPath))
            .or_else(|| {
                // A cut list ends before the target.
                let list = self.id_list.as_ref().filter(|list| list.error.is_none());
                let path = list.and_then(|list| list.path());
                from(path, PathSource::IdList)
            })
            .or_else(|| from(self.extra.environment.clone(), PathSource::Environment))
            .or_else(|| {
                let path = self.strings.relative_path.clone();
                from(path, PathSource::RelativePath)
            })
    }

    /// Every anomaly of the link itself; trailing data needs the file, see [has_trailing_data].
    pub fn anomalies(&self) -> Vec<LnkAnomaly> {
        let mut found = Vec::new();
        if self.target_mismatch() {
            found.push(LnkAnomaly::TargetMismatch);
        }
        if self.strings.arguments.as_deref().is_some_and(padded) {
            found.push(LnkAnomaly::ArgumentsPadded);
        }
        if let Some(t) = &self.extra.tracker
            && (&t.droid_volume, &t.droid_file) != (&t.birth_volume, &t.birth_file)
        {
            found.push(LnkAnomaly::DroidChanged);
        }
        found
    }

    /// `LinkInfo`'s local path. `None` if either half of it could not be read.
    pub(crate) fn local_path(&self) -> Option<String> {
        let info = self.link_info.as_ref()?;
        join(
            info.local_base_path.as_deref()?,
            info.common_path_suffix.as_deref()?,
        )
    }

    /// `LinkInfo`'s share and the path under it.
    pub(crate) fn network_path(&self) -> Option<String> {
        let info = self.link_info.as_ref()?;
        join(
            info.net_name.as_deref()?,
            info.common_path_suffix.as_deref()?,
        )
    }

    /// Whether the last item of a whole ID list is a file entry that neither of its names
    /// matches the end of the `LinkInfo` path. A name in an unknown code page is not compared.
    fn target_mismatch(&self) -> bool {
        let local = self.local_path().map(|path| (path, self.single_byte.base));
        let network = || self.network_path().map(|path| (path, self.single_byte.net));
        let Some((path, single_byte_base)) = local.or_else(network) else {
            return false;
        };
        let Some(list) = self.id_list.as_ref().filter(|list| list.error.is_none()) else {
            return false;
        };
        let Some(Ok(ShellItem::File(file))) = list.items.last() else {
            return false;
        };
        let path = path.trim_end_matches('\\');
        let (parent, name) = path.rsplit_once('\\').unwrap_or(("", path));
        let suffix = self.link_info.as_ref();
        let suffix = suffix.and_then(|info| info.common_path_suffix.as_deref());
        let single_byte = match suffix {
            Some(suffix) if !suffix.trim_start_matches('\\').is_empty() => self.single_byte.suffix,
            _ => single_byte_base,
        };
        // A non-ASCII byte before the last separator may be a double-byte character whose
        // second byte only looks like one.
        let code_page = !name.is_ascii() || parent.ends_with(|c: char| !c.is_ascii());
        if single_byte && code_page {
            return false;
        }
        let name = name.to_lowercase();
        [Some(&file.short_name), file.long_name.as_ref()]
            .into_iter()
            .flatten()
            .all(|other| other.to_lowercase() != name)
    }
}

/// `suffix` under `base`, with one separator; `None` without a base.
fn join(base: &str, suffix: &str) -> Option<String> {
    if base.is_empty() {
        return None;
    }
    let suffix = suffix.trim_start_matches('\\');
    Some(if suffix.is_empty() {
        base.to_string()
    } else {
        format!("{}\\{suffix}", base.trim_end_matches('\\'))
    })
}

fn padded(arguments: &str) -> bool {
    let mut run = 0;
    arguments.chars().any(|c| {
        run = if c.is_whitespace() || c.is_control() {
            run + 1
        } else {
            0
        };
        run >= PADDING
    })
}
