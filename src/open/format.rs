//! [`FormatFactory`] openers for LNK and Jump List files. Each yields a [`StructuredObject`]:
//! a link's fields as attributes, or one child link per entry of a Jump List.

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::sync::Arc;

use forensic_rs::prelude::*;
use forensic_rs::traits::vfs::VMetadata;
use frnsc_ole::OleFile;

use crate::jumplist::{MAX_JUMPLIST_SIZE, has_dest_list, parse_compound, parse_custom};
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

/// Opens a `.lnk` file as an object of kind `lnk`.
#[derive(Clone, Copy, Debug, Default)]
pub struct LnkFormatFactory;

/// Opens a `*.automaticDestinations-ms` file, a compound file with a `DestList` stream, as an
/// object of kind `jumplist`. With the default `Limits`, one over 32 MiB is not mounted.
#[derive(Clone, Copy, Debug, Default)]
pub struct AutomaticDestinationsFormatFactory;

/// Opens a `*.customDestinations-ms` file as an object of kind `jumplist`.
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
            attributes: link_attributes(&link, &data, ctx),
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

    /// Reads the whole of a compound file, up to the size limit: its `DestList` can be
    /// anywhere. One over the limit is `No`.
    fn probe(
        &self,
        file: &mut dyn VirtualFile,
        ctx: &MountContext<'_>,
    ) -> ForensicResult<ProbeScore> {
        probing(file, |file| {
            if read_up_to(file, CFB_MAGIC.len() as u64)? != CFB_MAGIC {
                return Ok(ProbeScore::No);
            }
            file.seek(SeekFrom::Start(0))?;
            let max = limit(ctx, MAX_JUMPLIST_SIZE);
            let data = read_up_to(file, max as u64 + 1)?;
            Ok(if data.len() <= max && has_dest_list(data) {
                ProbeScore::Exact
            } else {
                ProbeScore::No
            })
        })
    }

    fn mount(&self, file: Box<dyn VirtualFile>, ctx: &MountContext<'_>) -> ForensicResult<Mounted> {
        let data = read_whole(file, ctx, "JumpList", MAX_JUMPLIST_SIZE)?;
        let (list, ole) = parse_compound(data).map_err(|error| locate(error, ctx))?;
        let mut errors = list.errors;
        let mut children = Vec::new();
        for entry in list.entries {
            match entry {
                Ok(entry) => {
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
            children: Children::Streams(Box::new(ole), children),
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
            // A link with no end is read with all that follows, as it was here.
            let left = data.len().saturating_sub(entry.offset);
            let len = if entry.link.is_terminated() {
                entry.link.size
            } else {
                left.min(MAX_LNK_SIZE)
            };
            children.push(LocatorSegment::Offset {
                offset: entry.offset as u64,
                len: Some(len as u64),
            });
        }
        Ok(Mounted::Object(Arc::new(JumpListObject {
            attributes: list_attributes("custom", &errors, ctx),
            children: Children::Ranges(data, children),
        })))
    }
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
fn link_attributes(link: &ShellLink, data: &[u8], ctx: &MountContext<'_>) -> BTreeMap<Text, Field> {
    // The record is only where the fields are written: its provenance goes nowhere.
    let source = ProvenanceStore::new()
        .register_source(SourceKey::Path(ctx.locator().to_string()))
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
fn set_errors(
    attributes: &mut BTreeMap<Text, Field>,
    name: &'static str,
    errors: &[ForensicError],
) {
    if !errors.is_empty() {
        let errors = errors.iter().map(|error| Text::from(error.to_string()));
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

/// Where the links of a Jump List are.
enum Children {
    /// Streams of a compound file.
    Streams(Box<OleFile>, Vec<LocatorSegment>),
    /// Byte ranges of the file.
    Ranges(Vec<u8>, Vec<LocatorSegment>),
}

struct JumpListObject {
    attributes: BTreeMap<Text, Field>,
    children: Children,
}

impl StructuredObject for JumpListObject {
    fn kind(&self) -> &'static str {
        "jumplist"
    }

    fn children(&self) -> ForensicResult<Vec<(LocatorSegment, MountKind)>> {
        let (Children::Streams(_, segments) | Children::Ranges(_, segments)) = &self.children;
        Ok(segments
            .iter()
            .map(|segment| (segment.clone(), MountKind::Object))
            .collect())
    }

    fn open_child(&self, segment: &LocatorSegment) -> ForensicResult<Box<dyn VirtualFile>> {
        match &self.children {
            Children::Streams(ole, segments) if segments.contains(segment) => {
                ole.open_child(segment)
            }
            Children::Ranges(data, segments) if segments.contains(segment) => {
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
            _ => Err(no_child("JumpList", segment)),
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
