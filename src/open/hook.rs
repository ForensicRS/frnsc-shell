//! Provider hooks: what a link or a Jump List holds, as virtual children of its file, for
//! AI clients and the bridge.
//!
//! A hook is shown the file's first bytes only, so it reads the rest through the filesystem it
//! is built with. That **must be the provider's own access-checked filesystem**: a hook built
//! with another one reads what the provider's policy would refuse.
//!
//! Nothing is kept between requests: each one reads and decodes its file again.

use std::collections::BTreeMap;
use std::io::Read;
use std::sync::Arc;

use forensic_rs::capabilities::{
    CapabilityError, CapabilityErrorKind, CapabilityResult, CapabilityValue, Page, PageRequest,
    ProviderHook, ResourceContent, ResourceMetadata, VirtualEntry,
};
use forensic_rs::prelude::*;

use super::format::{link_attributes, set_errors};
use crate::jumplist::DEFAULT_MAX_STORAGES;
use crate::lnk::{MAX_LNK_SIZE, is_link_header, parse_link};
use crate::parser::jumplist::{CFB_SIGNATURE, app_id, decode, entry_fields, load};

/// The header of a custom destinations file: its version, 2, then two more numbers.
const CUSTOM_HEADER_SIZE: usize = 12;

/// The root leaf of `[jumplist]` that says what could not be read.
const ERRORS: &str = "jumplist.errors";

type Fields = BTreeMap<Text, Field>;

/// Serves the fields of a `*.lnk` as leaves of `[lnk]`, named as the parsers name them.
/// What could not be read of a damaged link is in `lnk.errors`.
///
/// `fs` must be the access-checked filesystem of the provider the hook is attached to.
pub struct LnkHook {
    fs: Arc<dyn FileSystem>,
}

/// Serves the entries of a Jump List as containers `0`, `1`, … of `[jumplist]`, each with
/// its fields as leaves. When part of the list could not be read, a last leaf,
/// `jumplist.errors`, says what.
///
/// `fs` must be the access-checked filesystem of the provider the hook is attached to.
pub struct JumpListHook {
    fs: Arc<dyn FileSystem>,
    max_storages: usize,
}

impl LnkHook {
    pub fn new(fs: Arc<dyn FileSystem>) -> Self {
        Self { fs }
    }

    fn fields(&self, path: &str, cancellation: &CancellationToken) -> CapabilityResult<Fields> {
        not_cancelled(cancellation)?;
        let data = self.read_file(path).map_err(failed)?;
        not_cancelled(cancellation)?;
        let link = parse_link(&data).map_err(undecodable)?;
        Ok(link_attributes(&link, &data, path.to_string()))
    }

    fn read_file(&self, path: &str) -> ForensicResult<Vec<u8>> {
        let mut data = Vec::new();
        // One byte more than a link may have, for the reader to refuse.
        self.fs
            .open(FPath::new(path))?
            .take(MAX_LNK_SIZE as u64 + 1)
            .read_to_end(&mut data)?;
        Ok(data)
    }
}

impl ProviderHook for LnkHook {
    fn name(&self) -> &str {
        "lnk"
    }

    fn matches_path(&self, path: &str) -> bool {
        has_extension(path, ".lnk")
    }

    fn matches_value(&self, _path: &str, value: &CapabilityValue) -> bool {
        matches!(value, CapabilityValue::Bytes(head) if is_link_header(head))
    }

    fn virtual_children(
        &self,
        parent_path: &str,
        _parent_value: &CapabilityValue,
        virtual_path: &str,
        page: PageRequest,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<Page<VirtualEntry>> {
        let fields = self.fields(parent_path, cancellation)?;
        match parts(virtual_path)[..] {
            [] => Ok(Page::from_vec(leaves(&fields), page)),
            [name] if fields.contains_key(name) => Ok(Page::from_vec(Vec::new(), page)),
            _ => Err(not_found()),
        }
    }

    fn read_virtual(
        &self,
        parent_path: &str,
        virtual_path: &str,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<ResourceContent> {
        let fields = self.fields(parent_path, cancellation)?;
        match parts(virtual_path)[..] {
            [name] => field(&fields, name),
            _ => Err(not_found()),
        }
    }

    fn metadata_virtual(
        &self,
        parent_path: &str,
        virtual_path: &str,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<ResourceMetadata> {
        let fields = self.fields(parent_path, cancellation)?;
        match parts(virtual_path)[..] {
            [] => Ok(ResourceMetadata::default()),
            [name] if fields.contains_key(name) => Ok(ResourceMetadata::default()),
            _ => Err(not_found()),
        }
    }
}

/// A decoded list: its entries, and what could not be read of it, as the field that says so.
struct List {
    entries: Vec<crate::parser::jumplist::Entry>,
    errors: Fields,
    app_id: Option<String>,
}

/// What a virtual path below `[jumplist]` names.
enum Node {
    Root,
    Errors,
    Entry(Fields),
    Field(Fields, String),
}

impl JumpListHook {
    pub fn new(fs: Arc<dyn FileSystem>) -> Self {
        Self {
            fs,
            max_storages: DEFAULT_MAX_STORAGES,
        }
    }

    /// Reads automatic lists with up to `max_storages` storages, instead of 2. A raised number
    /// costs memory: see [parse_automatic_with_max_storages](crate::parse_automatic_with_max_storages).
    pub fn with_max_storages(mut self, max_storages: usize) -> Self {
        self.max_storages = max_storages;
        self
    }

    fn list(&self, path: &str, cancellation: &CancellationToken) -> CapabilityResult<List> {
        not_cancelled(cancellation)?;
        let path = FPathBuf::from(path);
        let data = load(self.fs.as_ref(), &path).map_err(failed)?;
        not_cancelled(cancellation)?;
        let list = decode(data, &path, self.max_storages).map_err(undecodable)?;
        not_cancelled(cancellation)?;
        let mut errors = list.errors;
        let mut entries = Vec::new();
        for entry in list.entries {
            match entry {
                Ok(entry) => entries.push(entry),
                Err(error) => errors.push(error),
            }
        }
        let mut field = Fields::new();
        set_errors(&mut field, ERRORS, &errors);
        Ok(List {
            entries,
            errors: field,
            app_id: app_id(path.as_path()),
        })
    }
}

impl List {
    fn node(&self, virtual_path: &str) -> CapabilityResult<Node> {
        match parts(virtual_path)[..] {
            [] => Ok(Node::Root),
            [ERRORS] if !self.errors.is_empty() => Ok(Node::Errors),
            [entry] => Ok(Node::Entry(self.entry(entry)?)),
            [entry, name] => {
                let fields = self.entry(entry)?;
                if fields.contains_key(name) {
                    Ok(Node::Field(fields, name.to_string()))
                } else {
                    Err(not_found())
                }
            }
            _ => Err(not_found()),
        }
    }

    /// The fields of the entry `name` stands for: its index, written as the listing does.
    fn entry(&self, name: &str) -> CapabilityResult<Fields> {
        let entry = name
            .parse::<usize>()
            .ok()
            .filter(|index| index.to_string() == name)
            .and_then(|index| self.entries.get(index))
            .ok_or_else(not_found)?;
        // The record is only where the fields are written: its provenance goes nowhere.
        let source = ProvenanceStore::new()
            .register_source(SourceKey::Path(String::new()))
            .mint(Acquisition::ImageRead, Recovery::Allocated);
        let artifact = Artifact::from(WindowsArtifacts::JumpLists);
        let mut record = ForensicData::new("", artifact, source);
        let own: Vec<Text> = record.iter().map(|(name, _)| name.clone()).collect();
        entry_fields(&mut record, entry);
        let mut fields: Fields = record
            .iter()
            .filter(|(name, _)| !own.contains(name))
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect();
        if let Some(app_id) = &self.app_id {
            let app_id = Field::Text(app_id.clone().into());
            fields.insert(Text::Borrowed("jumplist.app_id"), app_id);
        }
        if let Some(link) = &entry.link {
            set_errors(&mut fields, "lnk.errors", &link.errors);
        }
        Ok(fields)
    }

    /// One page of the root: the entries, then the errors if there are any. Only the page's
    /// names are made.
    fn root_page(&self, page: PageRequest) -> Page<VirtualEntry> {
        let entries = self.entries.len() as u64;
        let total = entries + u64::from(!self.errors.is_empty());
        let end = page.offset.saturating_add(page.limit).min(total);
        let names = (page.offset..end)
            .map(|index| {
                if index < entries {
                    VirtualEntry::container(index.to_string())
                } else {
                    VirtualEntry::leaf(ERRORS)
                }
            })
            .collect();
        Page::with_total(names, total, page.offset)
    }
}

impl ProviderHook for JumpListHook {
    fn name(&self) -> &str {
        "jumplist"
    }

    fn matches_path(&self, path: &str) -> bool {
        has_extension(path, ".automaticdestinations-ms")
            || has_extension(path, ".customdestinations-ms")
    }

    fn matches_value(&self, path: &str, value: &CapabilityValue) -> bool {
        let CapabilityValue::Bytes(head) = value else {
            return false;
        };
        if has_extension(path, ".automaticdestinations-ms") {
            head.starts_with(&CFB_SIGNATURE)
        } else {
            head.len() >= CUSTOM_HEADER_SIZE && head.starts_with(&2u32.to_le_bytes())
        }
    }

    fn virtual_children(
        &self,
        parent_path: &str,
        _parent_value: &CapabilityValue,
        virtual_path: &str,
        page: PageRequest,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<Page<VirtualEntry>> {
        let list = self.list(parent_path, cancellation)?;
        Ok(match list.node(virtual_path)? {
            Node::Root => list.root_page(page),
            Node::Entry(fields) => Page::from_vec(leaves(&fields), page),
            Node::Errors | Node::Field(..) => Page::from_vec(Vec::new(), page),
        })
    }

    fn read_virtual(
        &self,
        parent_path: &str,
        virtual_path: &str,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<ResourceContent> {
        let list = self.list(parent_path, cancellation)?;
        match list.node(virtual_path)? {
            Node::Errors => field(&list.errors, ERRORS),
            Node::Field(fields, name) => field(&fields, &name),
            Node::Root | Node::Entry(_) => Err(not_found()),
        }
    }

    fn metadata_virtual(
        &self,
        parent_path: &str,
        virtual_path: &str,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<ResourceMetadata> {
        let list = self.list(parent_path, cancellation)?;
        list.node(virtual_path)?;
        Ok(ResourceMetadata::default())
    }
}

/// Whether `path` ends with `extension`, given in lower case, in any case.
fn has_extension(path: &str, extension: &str) -> bool {
    let path = path.as_bytes();
    path.len()
        .checked_sub(extension.len())
        .and_then(|start| path.get(start..))
        .is_some_and(|end| end.eq_ignore_ascii_case(extension.as_bytes()))
}

/// The names a virtual path is made of. No field or entry name holds a separator.
fn parts(virtual_path: &str) -> Vec<&str> {
    if virtual_path.is_empty() {
        return Vec::new();
    }
    // Three are one more than any node has.
    virtual_path.splitn(3, ['/', '\\']).collect()
}

fn leaves(fields: &Fields) -> Vec<VirtualEntry> {
    fields
        .keys()
        .map(|name| VirtualEntry::leaf(name.to_string()))
        .collect()
}

fn field(fields: &Fields, name: &str) -> CapabilityResult<ResourceContent> {
    let value = fields.get(name).ok_or_else(not_found)?;
    Ok(ResourceContent::Structured {
        value: CapabilityValue::from(value.clone()),
        media_type: None,
    })
}

fn not_found() -> CapabilityError {
    CapabilityError::new(CapabilityErrorKind::NotFound, "virtual resource not found")
}

/// For a file that could not be read. The backend's message stays behind: it names paths a
/// requester may not see.
fn failed(error: ForensicError) -> CapabilityError {
    CapabilityError::from_forensic(&error, "shell link or Jump List")
}

/// For bytes that were read and could not be decoded: the decoder's message, which knows no path,
/// says why and names the limit when it was one.
fn undecodable(error: ForensicError) -> CapabilityError {
    CapabilityError::new(failed(error.clone()).kind, error.to_string())
}

fn not_cancelled(cancellation: &CancellationToken) -> CapabilityResult<()> {
    if cancellation.is_cancelled() {
        return Err(CapabilityError::new(
            CapabilityErrorKind::Cancelled,
            "operation cancelled",
        ));
    }
    Ok(())
}
