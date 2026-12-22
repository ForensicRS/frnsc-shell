mod common;

use std::borrow::Cow;
use std::io::{Read, Seek, SeekFrom};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::*;
use forensic_rs::err::ErrorKind;
use forensic_rs::inventory::{EntryKind, InventoryEntry, InventoryWriter, MemoryInventory};
use forensic_rs::prelude::*;
use forensic_rs::traits::registry::RegValue;
use forensic_rs::traits::vfs::{DirEntry, VMetadata, VirtualFile};
use forensic_rs::utils::testing::{
    InMemoryVirtualFileSystem, TestingRegistry, assert_records_conform, collect_run,
};
use frnsc_shell::{LnkParserFactory, MAX_LNK_SIZE};

/// A link to C:\test\a.txt, with nothing else.
fn small() -> Vec<u8> {
    LinkBuilder {
        link_info: Some(
            LinkInfoBuilder {
                volume: Some(volume_id(3, 1, "", false)),
                local_base_path: Some(r"C:\test\a.txt"),
                ..Default::default()
            }
            .build(),
        ),
        ..Default::default()
    }
    .build()
}

type Items = Vec<ForensicResult<ForensicData>>;

fn run_sources(parser: &LnkParserFactory, sources: TriageSources) -> Items {
    let triage = TriageContext::new("HOST", "t");
    let cancellation = CancellationToken::new();
    let ctx = ParseContext::new(&sources, &triage, &cancellation);
    assert!(parser.can_parse(&ctx));
    let items = collect_run(parser.open(&ctx).unwrap()).unwrap();
    let records: Vec<&ForensicData> = items.iter().filter_map(|r| r.as_ref().ok()).collect();
    if !records.is_empty() {
        assert_records_conform(parser.descriptor(), records);
    }
    items
}

fn run(parser: &LnkParserFactory, fs: impl FileSystem + 'static) -> Items {
    run_sources(parser, TriageSources::builder().vfs(Arc::new(fs)).build())
}

fn memory(files: &[&str]) -> InMemoryVirtualFileSystem {
    files
        .iter()
        .fold(InMemoryVirtualFileSystem::new(), |fs, path| {
            fs.with_file(*path, small())
        })
}

fn oks(items: &Items) -> Vec<&ForensicData> {
    items.iter().filter_map(|r| r.as_ref().ok()).collect()
}

fn errs(items: &Items) -> Vec<String> {
    items
        .iter()
        .filter_map(|r| r.as_ref().err().map(ToString::to_string))
        .collect()
}

fn text<'a>(record: &'a ForensicData, field: &str) -> Option<&'a str> {
    record.field_as_str(field)
}

fn paths(items: &Items) -> Vec<String> {
    oks(items)
        .iter()
        .map(|r| text(r, ARTIFACT_PATH).unwrap().to_string())
        .collect()
}

#[test]
fn describes_itself() {
    let parser = LnkParserFactory::new();
    assert_eq!(parser.descriptor().id, "windows.lnk");
    assert_eq!(
        parser.descriptor().artifacts.as_ref(),
        &[Artifact::from(WindowsArtifacts::LnkFiles)]
    );
    // What a plan can lock. Not the group WindowsUserJumpLists: it names a registry artifact
    // that is not read.
    assert_eq!(
        parser.descriptor().requirements.as_ref(),
        &[
            Requirement::Artifact(ArtifactRef::from_static("WindowsUserRecentFiles")),
            Requirement::Artifact(ArtifactRef::from_static("WindowsStartupFolders")),
        ]
    );
}

#[test]
fn reads_every_lnk_on_the_source() {
    let fs = memory(&["dump/a.lnk", "deep/x/y/REPORT.LNK", "b.txt"]);
    let items = run(&LnkParserFactory::new(), fs);
    assert!(errs(&items).is_empty(), "{items:?}");
    assert_eq!(paths(&items), ["deep/x/y/REPORT.LNK", "dump/a.lnk"]);
    for r in oks(&items) {
        assert_eq!(text(r, EVENT_ACTION), Some("link-recorded"));
        assert_eq!(text(r, ARTIFACT_LOCATED_BY), Some("file_name"));
        assert!(r.field(TIMESTAMP).is_none());
        assert!(r.field(ARTIFACT_DEFINITION).is_none());
        assert!(r.field("lnk.file.created").is_none());
    }
}

#[test]
fn the_inventory_is_used_when_there_is_one() {
    let fs = memory(&["a.lnk", "in/B.LNK", "not-listed.lnk"]);
    let mut inventory = MemoryInventory::new();
    for (path, kind) in [
        ("in", EntryKind::Directory),
        ("in/B.LNK", EntryKind::File),
        ("a.lnk", EntryKind::File),
    ] {
        inventory
            .write(&InventoryEntry {
                path: path.into(),
                kind,
                size: None,
                attributes: 0,
                format: None,
                format_score: None,
                link_target: None,
            })
            .unwrap();
    }
    let inventory = Arc::new(inventory);
    let sources = || {
        TriageSources::builder()
            .vfs(Arc::new(fs.clone()))
            .inventory(inventory.clone())
            .build()
    };
    let items = run_sources(&LnkParserFactory::new(), sources());
    assert_eq!(paths(&items), ["a.lnk", "in/B.LNK"]);
    let folder = LnkParserFactory::new().with_folders([FPathBuf::from("in")]);
    assert_eq!(paths(&run_sources(&folder, sources())), ["in/B.LNK"]);
}

fn catalog() -> Arc<dyn ArtifactCatalog> {
    fn def(name: &'static str, paths: &'static [Cow<'static, str>]) -> ArtifactDefinition {
        ArtifactDefinition {
            name: Cow::Borrowed(name),
            aliases: Cow::Borrowed(&[]),
            doc: Cow::Borrowed(""),
            sources: Cow::Owned(vec![SourceEntry {
                source: ArtifactSource::File {
                    paths: Cow::Borrowed(paths),
                    separator: Separator::Backslash,
                },
                supported_os: Cow::Borrowed(&[]),
            }]),
            supported_os: Cow::Borrowed(&[Os::Windows]),
            urls: Cow::Borrowed(&[]),
        }
    }
    // The patterns ForensicArtifacts gives the two definitions.
    Arc::new(
        SliceCatalog::new(vec![
            def(
                "WindowsUserRecentFiles",
                &[
                    Cow::Borrowed(r"%%users.appdata%%\Microsoft\Office\Recent\*"),
                    Cow::Borrowed(r"%%users.appdata%%\Microsoft\Windows\Recent\*"),
                ],
            ),
            def(
                "WindowsStartupFolders",
                &[
                    Cow::Borrowed(
                        r"%%environ_allusersprofile%%\Microsoft\Windows\Start Menu\Programs\Startup\*",
                    ),
                    Cow::Borrowed(r"%%environ_allusersprofile%%\Start Menu\Programs\Startup\*"),
                    Cow::Borrowed(
                        r"%%users.appdata%%\Microsoft\Windows\Start Menu\Programs\Startup\*",
                    ),
                    Cow::Borrowed(r"%%users.userprofile%%\Start Menu\Programs\Startup\*"),
                ],
            ),
        ])
        .unwrap(),
    )
}

#[test]
fn definition_files_are_labelled() {
    let recent = "Users/bob/AppData/Roaming/Microsoft/Windows/Recent/a.lnk";
    let desktop = "Users/bob/Desktop/b.lnk";
    let fs = memory(&[recent, desktop, "c.lnk", "Users/d.lnk"]);
    let sources = TriageSources::builder()
        .vfs(Arc::new(fs))
        .catalog(catalog())
        .build();
    let items = run_sources(&LnkParserFactory::new(), sources);
    assert!(errs(&items).is_empty(), "{:?}", errs(&items));
    let by_path = |path: &str| {
        *oks(&items)
            .iter()
            .find(|r| text(r, ARTIFACT_PATH) == Some(path))
            .unwrap()
    };
    let a = by_path(recent);
    assert_eq!(text(a, ARTIFACT_LOCATED_BY), Some("location"));
    assert_eq!(text(a, ARTIFACT_DEFINITION), Some("WindowsUserRecentFiles"));
    assert_eq!(text(a, USER_NAME), Some("bob"));
    let b = by_path(desktop);
    assert_eq!(text(b, ARTIFACT_LOCATED_BY), Some("file_name"));
    assert!(b.field(ARTIFACT_DEFINITION).is_none());
    assert_eq!(text(b, USER_NAME), Some("bob"));
    assert!(by_path("c.lnk").field(USER_NAME).is_none());
    // A file right in Users is in nobody's profile.
    assert!(by_path("Users/d.lnk").field(USER_NAME).is_none());
}

#[test]
fn selections() {
    let fs = memory(&["Users/a/one.lnk", "Users/a/x/two.lnk", "Users/b/three.lnk"])
        .with_file("Users/a/x.bin", small());
    let folder = |written: &str| {
        let parser = LnkParserFactory::new().with_folders([FPathBuf::from(written)]);
        let items = run(&parser, fs.clone());
        assert!(errs(&items).is_empty(), "{items:?}");
        paths(&items)
    };
    let expected = ["Users/a/one.lnk", "Users/a/x/two.lnk"];
    for written in ["Users/a/", r"Users\a", "Users/a"] {
        assert_eq!(folder(written), expected, "{written}");
    }

    let parser = LnkParserFactory::new().with_files([FPathBuf::from("Users/a/x.bin")]);
    let items = run(&parser, fs.clone());
    assert_eq!(paths(&items), ["Users/a/x.bin"]);
    assert_eq!(text(oks(&items)[0], ARTIFACT_LOCATED_BY), Some("caller"));

    // A folder, a file inside it, the same file again and the folder again.
    let parser = LnkParserFactory::new()
        .with_folders(["Users/a", "Users/a/x"].map(FPathBuf::from))
        .with_files([r"Users\a\one.lnk", "Users/a/one.lnk"].map(FPathBuf::from));
    let items = run(&parser, fs.clone());
    assert_eq!(paths(&items), expected);
    assert_eq!(text(oks(&items)[0], ARTIFACT_LOCATED_BY), Some("caller"));
    // Another spelling of the case, on a filesystem that ignores it.
    let parser = LnkParserFactory::new()
        .with_folders([FPathBuf::from("Users/a")])
        .with_files([FPathBuf::from("users/A/ONE.lnk")]);
    let items = run(&parser, Fs::new(fs.clone()));
    assert_eq!(oks(&items).len(), 2, "{items:?}");

    let parser = LnkParserFactory::new()
        .with_folders(["nowhere", "Users/b", "Users/a/x.bin"].map(FPathBuf::from))
        .with_files(["gone.lnk", "Users"].map(FPathBuf::from));
    let items = run(&parser, fs);
    assert_eq!(paths(&items), ["Users/b/three.lnk"]);
    let errors = errs(&items);
    assert_eq!(errors.len(), 4, "{errors:?}");
    for name in ["nowhere", "gone.lnk", "x.bin", "Users"] {
        assert!(
            errors.iter().any(|e| e.contains(name)),
            "{name}: {errors:?}"
        );
    }
}

#[test]
fn one_bad_file_is_one_err() {
    let mut cut = small();
    cut.truncate(cut.len() - 4); // no terminal block
    let fs = memory(&["a.lnk", "c.lnk"])
        .with_file("b.lnk", vec![0u8; 16])
        .with_file("d.lnk", cut);
    let items = run(&LnkParserFactory::new(), fs);
    assert_eq!(paths(&items), ["a.lnk", "c.lnk", "d.lnk"]);
    let errors = errs(&items);
    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(errors[0].contains("b.lnk"), "{errors:?}");
    assert!(errors[1].contains("d.lnk"), "{errors:?}");
    assert!(errors[1].contains("terminal"), "{errors:?}");
}

#[test]
fn over_the_limit() {
    let size = MAX_LNK_SIZE + 100_000;
    let fs = Fs::new(InMemoryVirtualFileSystem::new().with_file("big.lnk", vec![0; size]));
    let read = fs.read.clone();
    let items = run(&LnkParserFactory::new(), fs);
    let errors = errs(&items);
    assert_eq!(items.len(), 1, "{errors:?}");
    assert!(errors[0].contains(&MAX_LNK_SIZE.to_string()), "{errors:?}");
    assert!(errors[0].contains("big.lnk"), "{errors:?}");
    assert_eq!(read.load(Ordering::Relaxed), MAX_LNK_SIZE + 1);
}

#[test]
fn record_fields() {
    const FILETIME: u64 = (1_221_251_237 + 11_644_473_600) * 10_000_000;
    let link = LinkBuilder {
        times: [FILETIME, FILETIME + 1, FILETIME + 2],
        file_size: 42,
        id_list: Some(vec![
            my_computer(),
            volume(r"C:\"),
            directory("test", "test", 0, 0, 0),
            file_item("b.txt", "b.txt"),
        ]),
        link_info: Some(
            LinkInfoBuilder {
                volume: Some(volume_id(3, 0x007A_8A81, "DATA", false)),
                local_base_path: Some(r"C:\test\a.txt"),
                network: Some(network_link(r"\\srv\share", None, None)),
                ..Default::default()
            }
            .build(),
        ),
        name: Some("a text file"),
        relative_path: Some(r".\a.txt"),
        working_dir: Some(r"C:\test"),
        arguments: Some("/n"),
        icon_location: Some("shell32.dll"),
        extra: vec![tracker("chris-xps", [[1; 16], droid(), [1; 16], [2; 16]])],
        ..Default::default()
    };
    let mut data = link.build();
    data.extend_from_slice(b"hidden");
    let fs = Fs::new(InMemoryVirtualFileSystem::new().with_file("r/a.lnk", data));
    let items = run(&LnkParserFactory::new(), fs);
    assert!(errs(&items).is_empty(), "{items:?}");
    let r = oks(&items)[0];
    for (field, value) in [
        (FILE_PATH, r"C:\test\a.txt"),
        (FILE_NAME, "a.txt"),
        (ARTIFACT_PATH, "r/a.lnk"),
        (ARTIFACT_LOCATED_BY, "file_name"),
        (EVENT_ACTION, "link-recorded"),
        ("lnk.path_source", "local_path"),
        ("lnk.local_path", r"C:\test\a.txt"),
        ("lnk.network_path", r"\\srv\share"),
        ("lnk.idlist_path", r"C:\test\b.txt"),
        ("lnk.relative_path", r".\a.txt"),
        ("lnk.arguments", "/n"),
        ("lnk.working_dir", r"C:\test"),
        ("lnk.icon_location", "shell32.dll"),
        ("lnk.description", "a text file"),
        ("lnk.volume_serial", "007A8A81"),
        ("lnk.volume_label", "DATA"),
        ("lnk.machine_id", "chris-xps"),
        ("lnk.mac_address", "00:11:22:33:44:55"),
    ] {
        assert_eq!(text(r, field), Some(value), "{field}");
    }
    assert_eq!(r.field_as_u64(FILE_SIZE), Some(42));
    assert_eq!(r.field_as_u64("lnk.drive_type"), Some(3));
    let time = |t| ForensicTimestamp::from_win_filetime(t);
    assert_eq!(r.field_as_date(FILE_CREATED), Some(&time(FILETIME)));
    assert_eq!(r.field_as_date(FILE_ACCESSED), Some(&time(FILETIME + 1)));
    assert_eq!(r.field_as_date(FILE_MODIFIED), Some(&time(FILETIME + 2)));
    assert_eq!(r.field_as_date("lnk.file.created"), Some(&time(CREATED)));
    assert_eq!(r.field_as_date("lnk.file.mtime"), Some(&time(MODIFIED)));
    assert_eq!(
        r.field("lnk.anomalies"),
        Some(&Field::Array(
            ["trailing_data", "target_mismatch", "droid_changed"]
                .map(Text::Borrowed)
                .to_vec()
        ))
    );
    assert!(r.field("process.command_line").is_none());
    assert!(r.field(TIMESTAMP).is_none());
}

#[test]
fn unset_values_are_left_out() {
    let data = LinkBuilder {
        name: Some(""),
        arguments: Some(""),
        ..Default::default()
    }
    .build();
    let fs = InMemoryVirtualFileSystem::new().with_file("a.lnk", data);
    let items = run(&LnkParserFactory::new(), fs);
    let r = oks(&items)[0];
    for field in [
        FILE_PATH,
        FILE_NAME,
        FILE_CREATED,
        FILE_ACCESSED,
        FILE_MODIFIED,
        "lnk.path_source",
        "lnk.description",
        "lnk.arguments",
        "lnk.anomalies",
        "lnk.drive_type",
    ] {
        assert!(r.field(field).is_none(), "{field}");
    }
}

#[test]
fn a_folder_too_deep_to_walk_is_an_err() {
    let deep = format!("{}a.lnk", "d/".repeat(40));
    let items = run(&LnkParserFactory::new(), memory(&[&deep, "top.lnk"]));
    assert_eq!(paths(&items), ["top.lnk"]);
    let errors = errs(&items);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].contains("32"), "{errors:?}");
    let error = items.iter().find_map(|i| i.as_ref().err()).unwrap();
    assert_eq!(error.kind(), ErrorKind::LimitExceeded, "{error}");
}

/// A version 1 GUID, as stored, whose node is 00:11:22:33:44:55.
fn droid() -> [u8; 16] {
    [
        1, 2, 3, 4, 5, 6, 0x07, 0x11, 0x89, 0x0A, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
    ]
}

const CREATED: u64 = 130_000_000_000_000_000;
const MODIFIED: u64 = 131_000_000_000_000_000;

/// The in-memory filesystem, with file times and counts of what is read.
struct Fs {
    inner: InMemoryVirtualFileSystem,
    read: Arc<AtomicUsize>,
    listed: Arc<AtomicUsize>,
    /// Folders that cannot be listed, all with the same error, which names no path.
    unreadable: &'static [&'static str],
}

impl Fs {
    fn new(inner: InMemoryVirtualFileSystem) -> Self {
        Self {
            inner,
            read: Arc::default(),
            listed: Arc::default(),
            unreadable: &[],
        }
    }

    /// The stored spelling of a path written in any case.
    fn stored(&self, path: &FPath) -> FPathBuf {
        let wanted = path.as_str().to_lowercase();
        let options = forensic_rs::core::fs::walk::WalkOptions::default();
        self.inner
            .walk(FPath::new(""), &options)
            .filter_map(Result::ok)
            .map(|entry| entry.path)
            .find(|p| p.to_string().to_lowercase() == wanted)
            .unwrap_or_else(|| path.to_owned())
    }
}

struct File {
    inner: Box<dyn VirtualFile>,
    read: Arc<AtomicUsize>,
}

impl Read for File {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.read.fetch_add(n, Ordering::Relaxed);
        Ok(n)
    }
}

impl Seek for File {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(pos)
    }
}

impl VirtualFile for File {
    fn metadata(&self) -> ForensicResult<VMetadata> {
        self.inner.metadata()
    }
}

impl FileSystem for Fs {
    fn open(&self, path: &FPath) -> ForensicResult<Box<dyn VirtualFile>> {
        Ok(Box::new(File {
            inner: self.inner.open(self.stored(path).as_path())?,
            read: self.read.clone(),
        }))
    }

    fn metadata(&self, path: &FPath) -> ForensicResult<VMetadata> {
        let mut metadata = self.inner.metadata(self.stored(path).as_path())?;
        metadata.times.created = Some(ForensicTimestamp::from_win_filetime(CREATED));
        metadata.times.modified = Some(ForensicTimestamp::from_win_filetime(MODIFIED));
        Ok(metadata)
    }

    fn read_dir(
        &self,
        path: &FPath,
    ) -> ForensicResult<Box<dyn Iterator<Item = ForensicResult<DirEntry>> + '_>> {
        self.listed.fetch_add(1, Ordering::Relaxed);
        if self.unreadable.contains(&path.as_str()) {
            return Err(ForensicError::other("test", "cannot list".to_string()));
        }
        self.inner.read_dir(path)
    }

    fn source(&self) -> SourceKind {
        self.inner.source()
    }
}

/// A registry whose profile list has bob, under C:\Users.
fn registry() -> TestingRegistry {
    let nt = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let mut registry = TestingRegistry::empty();
    registry.add_value(nt, "SystemRoot", RegValue::new_sz(r"C:\Windows"));
    registry.add_value(
        &format!(r"{nt}\ProfileList\S-1-5-21-1-2-3-1001"),
        "ProfileImagePath",
        RegValue::new_sz(r"C:\Users\bob"),
    );
    registry
}

#[test]
fn locations_of_known_profiles_and_of_startup_folders_are_labelled() {
    let recent = "Users/bob/AppData/Roaming/Microsoft/Windows/Recent/a.lnk";
    let office = "Users/bob/AppData/Roaming/Microsoft/Office/Recent/o.lnk";
    let startup = "Users/bob/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/s.lnk";
    let all = "ProgramData/Microsoft/Windows/Start Menu/Programs/Startup/p.lnk";
    // Not a profile the registry knows.
    let other = "Users/eve/AppData/Roaming/Microsoft/Windows/Recent/e.lnk";
    let fs = memory(&[recent, office, startup, all, other]);
    let sources = TriageSources::builder()
        .vfs(Arc::new(fs))
        .catalog(catalog())
        .registry(Arc::new(registry()))
        .build();
    let items = run_sources(&LnkParserFactory::new(), sources);
    assert!(errs(&items).is_empty(), "{:?}", errs(&items));
    let labels: Vec<_> = oks(&items)
        .iter()
        .map(|r| {
            (
                text(r, ARTIFACT_PATH).unwrap(),
                text(r, ARTIFACT_DEFINITION),
            )
        })
        .collect();
    let recent_files = Some("WindowsUserRecentFiles");
    let startup_folders = Some("WindowsStartupFolders");
    assert_eq!(
        labels,
        [
            (all, startup_folders),
            (office, recent_files),
            (recent, recent_files),
            (startup, startup_folders),
            (other, None),
        ]
    );
}

#[test]
fn labelling_reads_nothing_more() {
    let files = [
        "Users/bob/AppData/Roaming/Microsoft/Windows/Recent/a.lnk",
        "Users/bob/Desktop/b.lnk",
        "c.lnk",
    ];
    let listings = |catalog_: Option<Arc<dyn ArtifactCatalog>>| {
        let fs = Fs::new(memory(&files));
        let listed = fs.listed.clone();
        let mut sources = TriageSources::builder().vfs(Arc::new(fs));
        if let Some(catalog) = catalog_ {
            sources = sources.catalog(catalog);
        }
        let items = run_sources(&LnkParserFactory::new(), sources.build());
        assert_eq!(oks(&items).len(), 3);
        listed.load(Ordering::Relaxed)
    };
    assert_eq!(listings(Some(catalog())), listings(None));
}

#[test]
fn folders_outside_the_selection_are_not_read() {
    let mut fs = Fs::new(memory(&["Users/bob/Desktop/b.lnk", "Users/alice/x.lnk"]));
    fs.unreadable = &["Users/alice"];
    let sources = TriageSources::builder()
        .vfs(Arc::new(fs))
        .catalog(catalog())
        .build();
    let parser = LnkParserFactory::new().with_folders([FPathBuf::from("Users/bob")]);
    let items = run_sources(&parser, sources);
    assert!(errs(&items).is_empty(), "{:?}", errs(&items));
    assert_eq!(paths(&items), ["Users/bob/Desktop/b.lnk"]);
}

#[test]
fn an_empty_selection_reads_nothing() {
    let fs = || memory(&["a.lnk", "d/b.lnk"]);
    let none = LnkParserFactory::new().with_folders([]);
    assert!(run(&none, fs()).is_empty());
    let none = LnkParserFactory::new().with_files([]);
    assert!(run(&none, fs()).is_empty());
    let one = LnkParserFactory::new()
        .with_folders([])
        .with_files([FPathBuf::from("d/b.lnk")]);
    assert_eq!(paths(&run(&one, fs())), ["d/b.lnk"]);
}

#[test]
fn selections_from_the_current_folder() {
    let fs = || memory(&["a.lnk", "d/b.lnk"]);
    for written in ["./d", r".\d", "././d/"] {
        let parser = LnkParserFactory::new().with_folders([FPathBuf::from(written)]);
        assert_eq!(paths(&run(&parser, fs())), ["d/b.lnk"], "{written}");
    }
    for written in [".", "./"] {
        let parser = LnkParserFactory::new().with_folders([FPathBuf::from(written)]);
        assert_eq!(
            paths(&run(&parser, fs())),
            ["a.lnk", "d/b.lnk"],
            "{written}"
        );
    }
    let parser = LnkParserFactory::new().with_files([FPathBuf::from("./d/b.lnk")]);
    assert_eq!(paths(&run(&parser, fs())), ["d/b.lnk"]);
}

#[test]
fn overlapping_folders_report_a_problem_once() {
    let mut fs = Fs::new(memory(&["x/y/a.lnk", "x/y/z/b.lnk"]));
    fs.unreadable = &["x/y/z"];
    let parser = LnkParserFactory::new().with_folders(["x", "x/y"].map(FPathBuf::from));
    let items = run(&parser, fs);
    assert_eq!(paths(&items), ["x/y/a.lnk"]);
    assert_eq!(errs(&items).len(), 1, "{items:?}");

    // The walk from the root stops one folder short of the walk from "d".
    let deep = format!("{}a.lnk", "d/".repeat(40));
    let parser = LnkParserFactory::new().with_folders([".", "d"].map(FPathBuf::from));
    let items = run(&parser, memory(&[&deep]));
    let errors = errs(&items);
    assert_eq!(errors.len(), 1, "{errors:?}");
}

#[test]
fn unreadable_folders_with_the_same_error_are_each_reported() {
    let mut fs = Fs::new(memory(&["a/x.lnk", "b/x.lnk", "c.lnk"]));
    fs.unreadable = &["a", "b"];
    let items = run(&LnkParserFactory::new(), fs);
    assert_eq!(paths(&items), ["c.lnk"]);
    let errors = errs(&items);
    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(errors[0].contains("path: a"), "{errors:?}");
    assert!(errors[1].contains("path: b"), "{errors:?}");
}
