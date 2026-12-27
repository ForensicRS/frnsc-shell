//! [`FormatFactory`] openers for LNK and Jump List files. Each yields a [`StructuredObject`]:
//! a link's fields as attributes, or one child link per entry of a Jump List.

use std::collections::{BTreeMap, HashSet};
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::ops::ControlFlow;
use std::sync::Arc;

use forensic_rs::prelude::*;
use forensic_rs::traits::vfs::VMetadata;
use frnsc_ole::OleFile;

use crate::jumplist::{
    DEFAULT_MAX_STORAGES, DEST_LIST, MAX_JUMPLIST_SIZE, NoLink, entry_number, parse_compound,
    parse_custom, walk_directory,
};
use crate::lnk::{LINK_CLSID, MAX_LNK_SIZE, ShellLink, is_link_header, parse_link};
use crate::parser::jumplist::{app_id, unknown_categories};
use crate::parser::record::{link_fields, trailing_data};

const LNK_HEADER_SIZE: u64 = 0x4C;
const CFB_MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
const CUSTOM_HEADER_SIZE: usize = 12;
const CUSTOM_FOOTER: [u8; 4] = 0xBABF_FBABu32.to_le_bytes();
/// What the first category of a custom destinations file takes at most, up to the header of
/// its first link: type, name, entry count and class GUID.
const CUSTOM_CATEGORY_SIZE: u64 = 4 + 2 + 2 * u16::MAX as u64 + 4 + 16;

/// The most lines of `lnk.errors` or `jumplist.errors` an object keeps. One more says how many
/// are left out.
const MAX_OBJECT_ERRORS: usize = 100;

/// Opens a `.lnk` file as an object of kind `lnk`.
#[derive(Clone, Copy, Debug, Default)]
pub struct LnkFormatFactory;

/// Opens a `*.automaticDestinations-ms` file, a compound file with a `DestList` stream and no
/// stream or storage that a Jump List has not, as an object of kind `jumplist`. With the default `Limits`, one over 32 MiB is not mounted.
///
/// The mounted object holds the whole compound file and its directory in memory, though the
/// resolver's cache charges it the file's size only.
#[derive(Clone, Copy, Debug, Default)]
pub struct AutomaticDestinationsFormatFactory;

/// Opens a `*.customDestinations-ms` file as an object of kind `jumplist`.
///
/// The mounted object holds the whole file and one segment per link in memory, though the
/// resolver's cache charges it the file's size only.
#[derive(Clone, Copy, Debug, Default)]
pub struct CustomDestinationsFormatFactory;

impl FormatFactory for LnkFormatFactory {
    fn name(&self) -> &'static str {
        "frnsc-shell-lnk"
    }

    fn version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }

    fn yields(&self) -> MountKind {
        MountKind::Object
    }

    fn extensions(&self) -> &[&'static str] {
        &["lnk"]
    }

    fn probe(
        &self,
        file: &mut dyn VirtualFile,
        _ctx: &MountContext<'_>,
    ) -> ForensicResult<ProbeScore> {
        probing(file, |file| {
            let head = read_up_to(file, LNK_HEADER_SIZE)?;
            let link = head.len() as u64 == LNK_HEADER_SIZE && is_link_header(&head);
            Ok(if link {
                ProbeScore::Exact
            } else {
                ProbeScore::No
            })
        })
    }

    fn mount(&self, file: Box<dyn VirtualFile>, ctx: &MountContext<'_>) -> ForensicResult<Mounted> {
        let data = read_whole(file, ctx, "LNK", MAX_LNK_SIZE)?;
        let link = parse_link(&data).map_err(|error| locate(error, ctx))?;
        Ok(Mounted::Object(Arc::new(LinkObject {
            attributes: link_attributes(&link, &data, ctx.locator().to_string()),
        })))
    }
}

impl FormatFactory for AutomaticDestinationsFormatFactory {
    fn name(&self) -> &'static str {
        // Not `frnsc-shell-*` like the others: the resolver breaks an `Exact` tie by the smallest
        // `name()`, so this one must sort before the generic `frnsc-ole-object`.
        "frnsc-jumplist-automatic-destinations"
    }

    fn version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }

    fn yields(&self) -> MountKind {
        MountKind::Object
    }

    fn extensions(&self) -> &[&'static str] {
        &["automaticdestinations-ms"]
    }

    /// `Exact` when the directory holds what a Jump List does and nothing else, so that a document
    /// with a `DestList` added still reaches the openers of its own format. Reads the header and
    /// the directory only, up to the first record that a Jump List does not have. A file over the
    /// size limit, or one that cannot be read, is `No`: an error here would end the resolver's
    /// whole search.
    fn probe(
        &self,
        file: &mut dyn VirtualFile,
        ctx: &MountContext<'_>,
    ) -> ForensicResult<ProbeScore> {
        let max = limit(ctx, MAX_JUMPLIST_SIZE) as u64;
        probing(file, |file| {
            Ok(if is_jump_list(file, max).unwrap_or(false) {
                ProbeScore::Exact
            } else {
                ProbeScore::No
            })
        })
    }

    fn mount(&self, file: Box<dyn VirtualFile>, ctx: &MountContext<'_>) -> ForensicResult<Mounted> {
        let data = read_whole(file, ctx, "JumpList", MAX_JUMPLIST_SIZE)?;
        let (list, ole) =
            parse_compound(data, DEFAULT_MAX_STORAGES).map_err(|error| locate(error, ctx))?;
        let mut errors = list.errors;
        let mut children = Vec::new();
        for entry in list.entries {
            match entry {
                Ok(entry) => {
                    // It has no child to show for it.
                    if let (Some(NoLink::NoStream), Some(dest)) = (entry.no_link, &entry.dest) {
                        let what = format!(
                            "DestList entry {} ({}): no stream",
                            dest.entry_number, dest.path
                        );
                        errors.push(ForensicError::invalid_format("JumpList", what));
                    }
                    if let (Some(link), Some(stream)) = (entry.link, entry.stream) {
                        let name = format!("stream '{stream}'");
                        errors.extend(link_errors(&name, &link));
                        children.push(LocatorSegment::Stream(stream.into()));
                    }
                }
                Err(error) => errors.push(error),
            }
        }
        Ok(Mounted::Object(Arc::new(JumpListObject {
            attributes: list_attributes("automatic", &errors, ctx),
            children: Children::new(children),
            source: Source::Streams(Box::new(ole)),
        })))
    }
}

impl FormatFactory for CustomDestinationsFormatFactory {
    fn name(&self) -> &'static str {
        "frnsc-shell-custom-destinations"
    }

    fn version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }

    fn yields(&self) -> MountKind {
        MountKind::Object
    }

    fn extensions(&self) -> &[&'static str] {
        &["customdestinations-ms"]
    }

    /// `Exact` when the header and the start of the first category fit. A header with no
    /// category is `Strong`, and one with a broken first category, which can still be searched
    /// for links, `Weak`.
    fn probe(
        &self,
        file: &mut dyn VirtualFile,
        _ctx: &MountContext<'_>,
    ) -> ForensicResult<ProbeScore> {
        probing(file, |file| {
            let head = read_up_to(file, CUSTOM_HEADER_SIZE as u64)?;
            let mut r = ByteReader::new(&head);
            let (Ok(2), Ok(count), Ok(unknown)) =
                (r.read_u32_le(), r.read_u32_le(), r.read_u32_le())
            else {
                return Ok(ProbeScore::No);
            };
            let rest = read_up_to(file, CUSTOM_CATEGORY_SIZE)?;
            Ok(if count > 0 && first_category(&rest).unwrap_or(false) {
                ProbeScore::Exact
            } else if unknown != 0 {
                ProbeScore::No
            } else if count == 0 && rest.is_empty() {
                ProbeScore::Strong
            } else {
                ProbeScore::Weak
            })
        })
    }

    fn mount(&self, file: Box<dyn VirtualFile>, ctx: &MountContext<'_>) -> ForensicResult<Mounted> {
        let data = read_whole(file, ctx, "JumpList", MAX_JUMPLIST_SIZE)?;
        let list = parse_custom(&data).map_err(|error| locate(error, ctx))?;
        let mut errors = list.errors;
        errors.extend(unknown_categories(&list.categories));
        let mut children = Vec::new();
        for (index, entry) in list.entries.iter().enumerate() {
            let name = format!("entry {}", index + 1);
            errors.extend(link_errors(&name, &entry.link));
            // A link with no end is read from the same bytes as here.
            let len = if entry.link.is_terminated() {
                entry.link.size
            } else {
                entry.len
            };
            children.push(LocatorSegment::Offset {
                offset: entry.offset as u64,
                len: Some(len as u64),
            });
        }
        Ok(Mounted::Object(Arc::new(JumpListObject {
            attributes: list_attributes("custom", &errors, ctx),
            children: Children::new(children),
            source: Source::Bytes(data),
        })))
    }
}

/// Beside `DestList` and the links, the one other stream Windows is known to write. Not seen in
/// the lists of an evidence run; other tools document it.
const PROPERTY_STORE: &str = "DestListPropertyStore";
/// The object types of a directory record.
const UNUSED: u8 = 0;
const STREAM: u8 = 2;
const ROOT: u8 = 5;

/// Whether the compound file, of no more than `max` bytes, holds what a Jump List does and
/// nothing else: `DestList` in the root, streams named as links are, and no storage.
fn is_jump_list(file: &mut dyn VirtualFile, max: u64) -> ForensicResult<bool> {
    if read_up_to(file, CFB_MAGIC.len() as u64)? != CFB_MAGIC {
        return Ok(false);
    }
    // The size is found by seeking: what a backend reports of it may be wrong.
    let len = file.seek(SeekFrom::End(0))?;
    if len > max {
        return Ok(false);
    }
    let mut records = Vec::new();
    let mut foreign = false;
    walk_directory(file, len, DEFAULT_MAX_STORAGES, |record| {
        let name = stream_name(record);
        let is_dest_list = name.as_deref() == Some(DEST_LIST);
        foreign = match (records.len(), record[66]) {
            (0, kind) => kind != ROOT,
            (_, UNUSED) => false,
            (_, STREAM) => !name.is_some_and(|name| {
                is_dest_list || name == PROPERTY_STORE || entry_number(&name).is_some()
            }),
            _ => true,
        };
        let link = |at: usize| {
            let bytes = record.get(at..).and_then(<[u8]>::first_chunk::<4>);
            bytes.map_or(u32::MAX, |&bytes| u32::from_le_bytes(bytes))
        };
        records.push(Record {
            siblings: [link(68), link(72)],
            child: link(76),
            is_dest_list: is_dest_list && record[66] == STREAM,
        });
        if foreign {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    })?;
    Ok(!foreign && root_has_dest_list(&records))
}

/// What the probe keeps of a directory record.
struct Record {
    siblings: [u32; 2],
    child: u32,
    is_dest_list: bool,
}

/// Whether `DestList` is in the tree of siblings below the root, the first record.
fn root_has_dest_list(records: &[Record]) -> bool {
    let mut seen = vec![false; records.len()];
    let mut next: Vec<u32> = records.first().map(|root| root.child).into_iter().collect();
    while let Some(index) = next.pop() {
        let index = index as usize;
        let Some(record) = records.get(index) else {
            continue;
        };
        if std::mem::replace(&mut seen[index], true) {
            continue;
        }
        if record.is_dest_list {
            return true;
        }
        next.extend(record.siblings);
    }
    false
}

/// A directory record's name: UTF-16, with its size in bytes, the NUL included, at 64. `None` if
/// it is not one.
fn stream_name(record: &[u8; 128]) -> Option<String> {
    let size = usize::from(u16::from_le_bytes([record[64], record[65]]));
    let (units, odd) = record.get(..64)?.get(..size)?.as_chunks::<2>();
    let (_nul, units) = units.split_last().filter(|_| odd.is_empty())?;
    let units: Vec<u16> = units.iter().map(|&unit| u16::from_le_bytes(unit)).collect();
    String::from_utf16(&units).ok()
}

/// Whether a category starts as one does. `None` if it is cut.
fn first_category(data: &[u8]) -> Option<bool> {
    let mut r = ByteReader::new(data);
    match r.read_u32_le().ok()? {
        0 => {
            let units = usize::from(r.read_u16_le().ok()?);
            r.skip(2 * units).ok()?;
        }
        1 => {
            r.skip(4).ok()?;
            return Some(r.remaining_slice().starts_with(&CUSTOM_FOOTER));
        }
        2 => {}
        _ => return Some(false),
    }
    let count = r.read_u32_le().ok()?;
    let next: &[u8] = if count == 0 {
        &CUSTOM_FOOTER
    } else {
        &LINK_CLSID
    };
    Some(r.remaining_slice().starts_with(next))
}

/// Runs a probe from the start of the file and puts the position back, whatever it returns.
fn probing(
    file: &mut dyn VirtualFile,
    probe: impl FnOnce(&mut dyn VirtualFile) -> ForensicResult<ProbeScore>,
) -> ForensicResult<ProbeScore> {
    let position = file.stream_position()?;
    let score = match file.seek(SeekFrom::Start(0)) {
        Ok(_) => probe(file),
        Err(error) => Err(error.into()),
    };
    file.seek(SeekFrom::Start(position))?;
    score
}

fn read_up_to(file: &mut dyn VirtualFile, max: u64) -> ForensicResult<Vec<u8>> {
    let mut data = Vec::new();
    Read::take(file, max).read_to_end(&mut data)?;
    Ok(data)
}

/// The most bytes read of a file: the format's limit, within the caller's memory budget.
fn limit(ctx: &MountContext<'_>, format: usize) -> usize {
    format.min(ctx.limits().materialize_in_memory_limit)
}

fn read_whole(
    mut file: Box<dyn VirtualFile>,
    ctx: &MountContext<'_>,
    artifact: &'static str,
    format: usize,
) -> ForensicResult<Vec<u8>> {
    let max = limit(ctx, format);
    file.seek(SeekFrom::Start(0))?;
    let data = read_up_to(&mut *file, max as u64 + 1)?;
    if data.len() > max {
        // The reported size is for the message only: the read is what is bounded.
        let size = file.metadata().map(|metadata| metadata.size).unwrap_or(0);
        let error = ForensicError::limit_exceeded(
            artifact,
            LimitExceeded::MaterializedBytes {
                at: size.max(data.len() as u64),
                max: max as u64,
            },
        );
        return Err(locate(error, ctx));
    }
    Ok(data)
}

fn locate(error: ForensicError, ctx: &MountContext<'_>) -> ForensicError {
    error.with_path(ctx.locator().to_string())
}

/// The fields a parser's record of the link has of it.
pub(super) fn link_attributes(
    link: &ShellLink,
    data: &[u8],
    name: String,
) -> BTreeMap<Text, Field> {
    // The record is only where the fields are written: its provenance goes nowhere.
    let source = ProvenanceStore::new()
        .register_source(SourceKey::Path(name))
        .mint(Acquisition::ImageRead, Recovery::Allocated);
    let artifact = Artifact::from(WindowsArtifacts::LnkFiles);
    let mut record = ForensicData::new("", artifact, source);
    let own: Vec<Text> = record.iter().map(|(name, _)| name.clone()).collect();
    link_fields(&mut record, link);
    trailing_data(&mut record, link, data);
    let mut attributes: BTreeMap<Text, Field> = record
        .iter()
        .filter(|(name, _)| !own.contains(name))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    set_errors(&mut attributes, "lnk.errors", &link.errors);
    attributes
}

fn link_errors<'a>(name: &'a str, link: &'a ShellLink) -> impl Iterator<Item = ForensicError> + 'a {
    link.errors
        .iter()
        .map(move |error| ForensicError::other("JumpList", format!("{name}: {error}")))
}

fn list_attributes(
    kind: &'static str,
    errors: &[ForensicError],
    ctx: &MountContext<'_>,
) -> BTreeMap<Text, Field> {
    let mut attributes = BTreeMap::new();
    attributes.insert(
        Text::Borrowed("jumplist.kind"),
        Field::Text(Text::Borrowed(kind)),
    );
    if let Some(LocatorSegment::Path(path)) = ctx.locator().last()
        && let Some(id) = app_id(path.as_path())
    {
        attributes.insert(Text::Borrowed("jumplist.app_id"), Field::Text(id.into()));
    }
    set_errors(&mut attributes, "jumplist.errors", errors);
    attributes
}

/// What could not be read, so that a partial object does not pass for a whole one.
pub(super) fn set_errors(
    attributes: &mut BTreeMap<Text, Field>,
    name: &'static str,
    errors: &[ForensicError],
) {
    if !errors.is_empty() {
        let left = errors.len().saturating_sub(MAX_OBJECT_ERRORS);
        let more = (left > 0).then(|| Text::from(format!("{left} more not listed")));
        let errors = errors
            .iter()
            .take(MAX_OBJECT_ERRORS)
            .map(|error| Text::from(error.to_string()))
            .chain(more);
        attributes.insert(Text::Borrowed(name), Field::Array(errors.collect()));
    }
}

struct LinkObject {
    attributes: BTreeMap<Text, Field>,
}

impl StructuredObject for LinkObject {
    fn kind(&self) -> &'static str {
        "lnk"
    }

    fn children(&self) -> ForensicResult<Vec<(LocatorSegment, MountKind)>> {
        Ok(Vec::new())
    }

    fn open_child(&self, segment: &LocatorSegment) -> ForensicResult<Box<dyn VirtualFile>> {
        Err(no_child("LNK", segment))
    }

    fn attributes(&self) -> BTreeMap<Text, Field> {
        self.attributes.clone()
    }
}

/// What the links of a Jump List are read from.
enum Source {
    /// The streams of a compound file.
    Streams(Box<OleFile>),
    /// Byte ranges of the file.
    Bytes(Vec<u8>),
}

/// The children of a Jump List, in order and for lookup.
struct Children {
    order: Vec<LocatorSegment>,
    known: HashSet<LocatorSegment>,
}

impl Children {
    fn new(order: Vec<LocatorSegment>) -> Self {
        let known = order.iter().cloned().collect();
        Self { order, known }
    }
}

struct JumpListObject {
    attributes: BTreeMap<Text, Field>,
    children: Children,
    source: Source,
}

impl StructuredObject for JumpListObject {
    fn kind(&self) -> &'static str {
        "jumplist"
    }

    fn children(&self) -> ForensicResult<Vec<(LocatorSegment, MountKind)>> {
        let segments = self.children.order.iter();
        Ok(segments
            .map(|segment| (segment.clone(), MountKind::Object))
            .collect())
    }

    fn open_child(&self, segment: &LocatorSegment) -> ForensicResult<Box<dyn VirtualFile>> {
        if !self.children.known.contains(segment) {
            return Err(no_child("JumpList", segment));
        }
        match &self.source {
            Source::Streams(ole) => ole.open_child(segment),
            Source::Bytes(data) => {
                let &LocatorSegment::Offset {
                    offset,
                    len: Some(len),
                } = segment
                else {
                    return Err(no_child("JumpList", segment));
                };
                let bytes = data
                    .get(offset as usize..)
                    .and_then(|rest| rest.get(..len as usize))
                    .ok_or_else(|| no_child("JumpList", segment))?;
                Ok(Box::new(Bytes(Cursor::new(bytes.to_vec()))))
            }
        }
    }

    fn attributes(&self) -> BTreeMap<Text, Field> {
        self.attributes.clone()
    }
}

fn no_child(artifact: &'static str, segment: &LocatorSegment) -> ForensicError {
    ForensicError::invalid_format(artifact, format!("no child at {segment:?}"))
}

/// A child copied out of its file.
struct Bytes(Cursor<Vec<u8>>);

impl Read for Bytes {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}

impl Seek for Bytes {
    fn seek(&mut self, position: SeekFrom) -> std::io::Result<u64> {
        self.0.seek(position)
    }
}

impl VirtualFile for Bytes {
    fn metadata(&self) -> ForensicResult<VMetadata> {
        Ok(VMetadata {
            file_type: VFileType::File,
            size: self.0.get_ref().len() as u64,
            allocated_size: None,
            times: Default::default(),
            id: None,
            attributes: FileAttributes::empty(),
        })
    }
}
