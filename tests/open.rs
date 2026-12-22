mod common;

use std::io::{Read, Seek, SeekFrom};
use std::sync::Arc;

use common::*;
use forensic_rs::core::limits::{Limits, MemorySpillStore};
use forensic_rs::core::locator::{EvidenceLocator, LocatorSegment};
use forensic_rs::prelude::*;
use forensic_rs::utils::testing::InMemoryVirtualFileSystem;
use frnsc_shell::{
    AutomaticDestinationsFormatFactory, CustomDestinationsFormatFactory, LnkFormatFactory,
    MAX_LNK_SIZE, parse_custom, parse_link,
};

const AUTO: &str = "x/5f7b5f1e01b83767.automaticDestinations-ms";
const CUSTOM: &str = "x/9b9cdc69c1c24e2b.customDestinations-ms";

fn link(path: &'static str) -> Vec<u8> {
    LinkBuilder {
        link_info: Some(
            LinkInfoBuilder {
                volume: Some(volume_id(3, 1, "", false)),
                local_base_path: Some(path),
                ..Default::default()
            }
            .build(),
        ),
        ..Default::default()
    }
    .build()
}

fn automatic() -> Vec<u8> {
    let data = destlist(
        3,
        &[
            Dest {
                entry_number: 1,
                ..Default::default()
            },
            Dest {
                entry_number: 2,
                ..Default::default()
            },
        ],
    );
    cfb(&[
        ("DestList", &data),
        ("1", &link(r"C:\a.txt")),
        ("2", &link(r"C:\b.txt")),
    ])
}

fn customs() -> Vec<u8> {
    custom(&[
        named_category("mine", &[link(r"C:\a.txt")]),
        known_category(1),
        tasks_category(&[link(r"C:\b.txt")]),
    ])
}

fn memory(files: &[(&str, Vec<u8>)]) -> Arc<dyn FileSystem> {
    Arc::new(
        files
            .iter()
            .fold(InMemoryVirtualFileSystem::new(), |fs, (path, data)| {
                fs.with_file(*path, data.clone())
            }),
    )
}

fn with_context<T>(
    fs: &Arc<dyn FileSystem>,
    path: &str,
    limits: &Limits,
    run: impl FnOnce(&MountContext<'_>) -> T,
) -> T {
    let locator = EvidenceLocator::root().push(LocatorSegment::Path(FPathBuf::from(path)));
    let spill = MemorySpillStore::default();
    let cancellation = CancellationToken::new();
    run(&MountContext::new(
        fs,
        &locator,
        limits,
        0,
        &spill,
        None,
        &cancellation,
    ))
}

fn probe(factory: &dyn FormatFactory, data: Vec<u8>) -> ProbeScore {
    let fs = memory(&[("f", data)]);
    let mut file = fs.open(FPath::new("f")).unwrap();
    file.seek(SeekFrom::Start(3)).ok();
    let before = file.stream_position().unwrap();
    let score = with_context(&fs, "f", &Limits::default(), |ctx| {
        factory.probe(file.as_mut(), ctx).unwrap()
    });
    assert_eq!(
        file.stream_position().unwrap(),
        before,
        "{}",
        factory.name()
    );
    score
}

fn mount_with(
    factory: &dyn FormatFactory,
    path: &str,
    data: Vec<u8>,
    limits: &Limits,
) -> ForensicResult<Arc<dyn StructuredObject>> {
    let fs = memory(&[(path, data)]);
    let file = fs.open(FPath::new(path)).unwrap();
    let mounted = with_context(&fs, path, limits, |ctx| factory.mount(file, ctx))?;
    Ok(mounted.as_object().expect("an object").clone())
}

fn mount(factory: &dyn FormatFactory, path: &str, data: Vec<u8>) -> Arc<dyn StructuredObject> {
    mount_with(factory, path, data, &Limits::default()).unwrap()
}

fn read(object: &dyn StructuredObject, segment: &LocatorSegment) -> Vec<u8> {
    let mut bytes = Vec::new();
    object
        .open_child(segment)
        .unwrap()
        .read_to_end(&mut bytes)
        .unwrap();
    bytes
}

fn targets(object: &dyn StructuredObject) -> Vec<String> {
    let children = object.children().unwrap();
    children
        .iter()
        .map(|(segment, kind)| {
            assert_eq!(*kind, MountKind::Object);
            let link = parse_link(&read(object, segment)).unwrap();
            assert!(link.errors.is_empty(), "{:?}", link.errors);
            link.target().unwrap().0
        })
        .collect()
}

fn text(object: &dyn StructuredObject, name: &str) -> Option<String> {
    match object.attributes().get(name)? {
        Field::Text(value) => Some(value.to_string()),
        other => panic!("{other:?}"),
    }
}

#[test]
fn factories_name_what_they_open() {
    let factories: [(&dyn FormatFactory, &str, &str); 3] = [
        (&LnkFormatFactory, "frnsc-shell-lnk", "lnk"),
        (
            &AutomaticDestinationsFormatFactory,
            "frnsc-jumplist-automatic-destinations",
            "automaticdestinations-ms",
        ),
        (
            &CustomDestinationsFormatFactory,
            "frnsc-shell-custom-destinations",
            "customdestinations-ms",
        ),
    ];
    for (factory, name, extension) in factories {
        assert_eq!(factory.name(), name);
        assert_eq!(factory.extensions(), [extension]);
        assert_eq!(factory.yields(), MountKind::Object);
    }
}

#[test]
fn probe_is_exact_for_its_own_format_only() {
    let factories: [&dyn FormatFactory; 3] = [
        &LnkFormatFactory,
        &AutomaticDestinationsFormatFactory,
        &CustomDestinationsFormatFactory,
    ];
    let random: Vec<u8> = (0..4096u32).map(|i| (i * 131 % 251) as u8).collect();
    for (own, data) in [link(r"C:\a.txt"), automatic(), customs()]
        .into_iter()
        .enumerate()
    {
        for (i, factory) in factories.iter().enumerate() {
            let expected = if i == own {
                ProbeScore::Exact
            } else {
                ProbeScore::No
            };
            assert_eq!(probe(*factory, data.clone()), expected, "{i} on {own}");
        }
    }
    for factory in factories {
        for data in [random.clone(), Vec::new(), vec![2, 0, 0, 0]] {
            assert_eq!(probe(factory, data), ProbeScore::No, "{}", factory.name());
        }
    }
}

#[test]
fn probe_of_custom_destinations_looks_at_the_first_category() {
    let factory = CustomDestinationsFormatFactory;
    for data in [
        custom(&[known_category(2)]),
        custom(&[tasks_category(&[])]),
        custom(&[named_category("", &[])]),
    ] {
        assert_eq!(probe(&factory, data), ProbeScore::Exact);
    }
    // No category, or a broken one: still likely enough to be read.
    assert_eq!(probe(&factory, custom(&[])), ProbeScore::Strong);
    let mut broken = customs();
    broken[12] = 9;
    assert_eq!(probe(&factory, broken), ProbeScore::Weak);
}

#[test]
fn a_compound_file_without_a_destlist_is_no() {
    let factory = AutomaticDestinationsFormatFactory;
    assert_eq!(probe(&factory, cfb(&[("1", &link("a"))])), ProbeScore::No);
    let mut magic = automatic();
    magic.truncate(8);
    assert_eq!(probe(&factory, magic), ProbeScore::No);
}

/// One added `DestList` must not hide a document from the openers of its own format.
#[test]
fn a_compound_file_that_is_not_a_jump_list_is_no() {
    let factory = AutomaticDestinationsFormatFactory;
    let data = destlist(3, &[Dest::default()]);
    let a = link("a");
    for other in ["WordDocument", "1A", "01", "\u{5}SummaryInformation"] {
        for streams in [
            [("DestList", &data[..]), ("1", &a[..]), (other, &a[..])],
            [(other, &a[..]), ("1", &a[..]), ("DestList", &data[..])],
        ] {
            assert_eq!(probe(&factory, cfb(&streams)), ProbeScore::No, "{other}");
        }
    }
    let lists = [
        vec![("DestList", &data[..])],
        vec![
            ("DestList", &data),
            ("DestListPropertyStore", b"x"),
            ("1f", &a),
        ],
    ];
    for streams in lists {
        assert_eq!(probe(&factory, cfb(&streams)), ProbeScore::Exact);
    }

    // A storage.
    let mut storage = automatic();
    let at = dir_entry(&storage, "2");
    storage[at + 66] = 1;
    assert_eq!(probe(&factory, storage), ProbeScore::No);
    // A DestList that is in the directory but not in the root's tree.
    let mut loose = cfb(&[("1", &a), ("DestList", &data)]);
    let at = dir_entry(&loose, "1");
    loose[at + 72..at + 76].fill(0xFF);
    assert_eq!(probe(&factory, loose), ProbeScore::No);
    // Siblings that point at each other.
    let mut looped = cfb(&[("1", &a), ("2", &a), ("DestList", &data)]);
    let at = dir_entry(&looped, "2");
    looped[at + 72..at + 76].copy_from_slice(&1u32.to_le_bytes());
    assert_eq!(probe(&factory, looped), ProbeScore::No);
}

#[test]
fn an_automatic_list_wins_over_the_generic_ole_object() {
    let ours: Vec<Arc<dyn FormatFactory>> = vec![
        Arc::new(LnkFormatFactory),
        Arc::new(AutomaticDestinationsFormatFactory),
        Arc::new(CustomDestinationsFormatFactory),
    ];
    let resolver = MountResolver::builder()
        .factory(Arc::new(frnsc_ole::OleFormatFactory::new()))
        .factories(ours)
        .build();
    let data = destlist(3, &[Dest::default()]);
    let document = cfb(&[("WordDocument", &[7; 5000]), ("DestList", &data)]);
    let fs = memory(&[(AUTO, automatic()), ("a.doc", document)]);
    for (path, ours) in [(AUTO, true), ("a.doc", false)] {
        let locator = EvidenceLocator::root().push(LocatorSegment::Path(FPathBuf::from(path)));
        let file = fs.open(FPath::new(path)).unwrap();
        let mounted = resolver
            .resolve(&fs, &locator, file, None, &CancellationToken::new())
            .unwrap();
        let kind = mounted.as_object().unwrap().kind();
        assert_eq!(kind == "jumplist", ours, "{path}: {kind}");
    }
}

#[test]
fn a_link_has_its_fields_and_no_children() {
    let object = mount(&LnkFormatFactory, "a.lnk", link(r"C:\a.txt"));
    assert_eq!(object.kind(), "lnk");
    assert_eq!(text(&*object, "file.path").as_deref(), Some(r"C:\a.txt"));
    assert_eq!(
        text(&*object, "lnk.local_path").as_deref(),
        Some(r"C:\a.txt")
    );
    let attributes = object.attributes();
    assert!(attributes.contains_key("file.size"));
    assert!(!attributes.contains_key("artifact.host"));
    assert!(!attributes.contains_key("artifact.name"));
    assert!(!attributes.contains_key("lnk.errors"));
    assert!(object.children().unwrap().is_empty());
    assert!(
        object
            .open_child(&LocatorSegment::Stream("1".into()))
            .is_err()
    );
}

#[test]
fn a_damaged_link_says_so() {
    let mut data = link(r"C:\a.txt");
    data.truncate(data.len() - 6);
    let object = mount(&LnkFormatFactory, "a.lnk", data);
    assert!(object.attributes().contains_key("lnk.errors"));

    let mut data = link(r"C:\a.txt");
    data.extend(b"hidden");
    let object = mount(&LnkFormatFactory, "a.lnk", data);
    match object.attributes().get("lnk.anomalies") {
        Some(Field::Array(names)) => assert!(names.iter().any(|n| n == "trailing_data")),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_jump_list_has_one_child_per_link() {
    for (factory, path, data, kind) in [
        (
            &AutomaticDestinationsFormatFactory as &dyn FormatFactory,
            AUTO,
            automatic(),
            "automatic",
        ),
        (
            &CustomDestinationsFormatFactory,
            CUSTOM,
            customs(),
            "custom",
        ),
    ] {
        let object = mount(factory, path, data);
        assert_eq!(object.kind(), "jumplist");
        assert_eq!(targets(&*object), [r"C:\a.txt", r"C:\b.txt"]);
        assert_eq!(text(&*object, "jumplist.kind").as_deref(), Some(kind));
        let app_id = text(&*object, "jumplist.app_id").unwrap();
        assert_eq!(app_id.len(), 16);
        assert!(!object.attributes().contains_key("jumplist.errors"));
        assert!(object.open_child(&LocatorSegment::Cell(1)).is_err());
    }
}

#[test]
fn a_damaged_jump_list_says_so() {
    let data = destlist(3, &[Dest::default()]);
    let file = cfb(&[("DestList", &data), ("1", b"not a link")]);
    let object = mount(&AutomaticDestinationsFormatFactory, AUTO, file);
    assert!(object.children().unwrap().is_empty());
    assert!(object.attributes().contains_key("jumplist.errors"));
}

#[test]
fn carved_and_cut_links_are_children_too() {
    let mut data = customs();
    data[12] = 9;
    let object = mount(&CustomDestinationsFormatFactory, CUSTOM, data);
    assert_eq!(targets(&*object), [r"C:\a.txt", r"C:\b.txt"]);

    let mut data = custom(&[tasks_category(&[link(r"C:\a.txt")])]);
    data.truncate(data.len() - 6);
    let object = mount(&CustomDestinationsFormatFactory, CUSTOM, data);
    let children = object.children().unwrap();
    assert_eq!(children.len(), 1);
    let link = parse_link(&read(&*object, &children[0].0)).unwrap();
    assert_eq!(link.target().unwrap().0, r"C:\a.txt");
}

#[test]
fn a_file_over_a_limit_is_an_error_naming_it() {
    let small = Limits {
        materialize_in_memory_limit: 64,
        ..Limits::default()
    };
    let mut huge = link(r"C:\a.txt");
    huge.resize(MAX_LNK_SIZE + 1, 0);
    let big = Limits::default();
    for (factory, data, limits, limit) in [
        (
            &LnkFormatFactory as &dyn FormatFactory,
            huge,
            &big,
            MAX_LNK_SIZE,
        ),
        (&LnkFormatFactory, link(r"C:\a.txt"), &small, 64),
        (&AutomaticDestinationsFormatFactory, automatic(), &small, 64),
        (&CustomDestinationsFormatFactory, customs(), &small, 64),
    ] {
        let error = mount_with(factory, "f", data, limits).err().unwrap();
        assert!(error.to_string().contains(&limit.to_string()), "{error}");
    }
}

#[test]
fn a_container_filesystem_still_reads_a_link_as_a_file() {
    let data = link(r"C:\a.txt");
    let resolver = MountResolver::builder()
        .factory(Arc::new(LnkFormatFactory))
        .factory(Arc::new(AutomaticDestinationsFormatFactory))
        .factory(Arc::new(CustomDestinationsFormatFactory))
        .build();
    let fs = ContainerFs::new(memory(&[("a.lnk", data.clone())]), Arc::new(resolver));
    let metadata = fs.metadata(FPath::new("a.lnk")).unwrap();
    assert!(metadata.is_file());
    let mut read = Vec::new();
    fs.open(FPath::new("a.lnk"))
        .unwrap()
        .read_to_end(&mut read)
        .unwrap();
    assert_eq!(read, data);
    assert!(fs.read_dir(FPath::new("a.lnk")).is_err());
}

/// A file that counts the bytes read of it, and fails reads that reach `fails_at`.
struct Watched {
    data: std::io::Cursor<Vec<u8>>,
    read: usize,
    fails_at: u64,
}

impl Watched {
    fn new(data: Vec<u8>) -> Self {
        Self {
            data: std::io::Cursor::new(data),
            read: 0,
            fails_at: u64::MAX,
        }
    }
}

impl Read for Watched {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.data.position() + buf.len() as u64 > self.fails_at {
            return Err(std::io::Error::other("bad sector"));
        }
        let n = self.data.read(buf)?;
        self.read += n;
        Ok(n)
    }
}

impl Seek for Watched {
    fn seek(&mut self, position: SeekFrom) -> std::io::Result<u64> {
        self.data.seek(position)
    }
}

impl VirtualFile for Watched {
    fn metadata(&self) -> ForensicResult<forensic_rs::traits::vfs::VMetadata> {
        Err(ForensicError::other("test", "no metadata".to_string()))
    }
}

fn probe_watched(factory: &dyn FormatFactory, file: &mut Watched) -> ForensicResult<ProbeScore> {
    let fs = memory(&[]);
    file.seek(SeekFrom::Start(3)).unwrap();
    let score = with_context(&fs, "f", &Limits::default(), |ctx| factory.probe(file, ctx));
    assert_eq!(file.stream_position().unwrap(), 3, "{}", factory.name());
    score
}

#[test]
fn the_automatic_probe_reads_only_the_directory() {
    let big = vec![7; 1 << 20];
    let data = destlist(3, &[Dest::default()]);
    for (streams, expected) in [
        (
            vec![("1", &big[..]), ("2", &big[..]), ("DestList", &data[..])],
            ProbeScore::Exact,
        ),
        (vec![("WordDocument", &big[..])], ProbeScore::No),
    ] {
        let mut file = Watched::new(cfb(&streams));
        let score = probe_watched(&AutomaticDestinationsFormatFactory, &mut file).unwrap();
        assert_eq!(score, expected);
        assert!(file.read <= 4096, "{} bytes read", file.read);
    }
}

#[test]
fn a_probe_puts_the_position_back_when_a_read_fails() {
    for fails_at in [0, 600] {
        let mut file = Watched::new(automatic());
        file.fails_at = fails_at;
        let score = probe_watched(&AutomaticDestinationsFormatFactory, &mut file).unwrap();
        assert_eq!(score, ProbeScore::No, "failing at {fails_at}");
    }
    let mut file = Watched::new(link(r"C:\a.txt"));
    file.fails_at = 0;
    assert!(probe_watched(&LnkFormatFactory, &mut file).is_err());
    let mut file = Watched::new(customs());
    file.fails_at = 0;
    assert!(probe_watched(&CustomDestinationsFormatFactory, &mut file).is_err());
}

fn lines(object: &dyn StructuredObject, name: &str) -> Vec<String> {
    match object.attributes().get(name) {
        Some(Field::Array(lines)) => lines.iter().map(ToString::to_string).collect(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_destlist_entry_with_no_stream_is_reported() {
    let data = destlist(
        3,
        &[
            Dest::default(),
            Dest {
                entry_number: 7,
                path: r"C:\gone.txt",
                ..Default::default()
            },
        ],
    );
    let file = cfb(&[("DestList", &data), ("1", &link(r"C:\a.txt"))]);
    let object = mount(&AutomaticDestinationsFormatFactory, AUTO, file);
    assert_eq!(object.children().unwrap().len(), 1);
    let errors = lines(&*object, "jumplist.errors");
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].contains("entry 7"), "{}", errors[0]);
    assert!(errors[0].contains(r"C:\gone.txt"), "{}", errors[0]);
}

#[test]
fn an_object_keeps_a_capped_list_of_errors() {
    let dests: Vec<Dest> = (1..=150)
        .map(|entry_number| Dest {
            entry_number,
            ..Default::default()
        })
        .collect();
    let file = cfb(&[("DestList", &destlist(3, &dests))]);
    let object = mount(&AutomaticDestinationsFormatFactory, AUTO, file);
    let errors = lines(&*object, "jumplist.errors");
    assert_eq!(errors.len(), 101);
    assert_eq!(errors[100], "50 more not listed");
}

#[test]
fn a_child_of_a_cut_link_is_what_was_read_of_it() {
    // Links without their terminal block, each followed by what no block can start with, so
    // that reading past the next header gets no further.
    let mut cut = link(r"C:\a.txt");
    cut.truncate(cut.len() - 4);
    cut.extend([0xFF; 8]);
    let mut data = custom(&[]);
    data[4] = 1;
    data.extend(9u32.to_le_bytes());
    for _ in 0..20 {
        data.extend(&cut);
    }
    let list = parse_custom(&data).unwrap();
    assert_eq!(list.entries.len(), 20);
    let object = mount(&CustomDestinationsFormatFactory, CUSTOM, data.clone());
    let children = object.children().unwrap();
    let mut copied = 0;
    for ((segment, _), entry) in children.iter().zip(&list.entries) {
        let bytes = read(&*object, segment);
        copied += bytes.len();
        let link = parse_link(&bytes).unwrap();
        assert_eq!(link.size, entry.link.size);
        assert_eq!(link.errors.len(), entry.link.errors.len());
        assert_eq!(link.target(), entry.link.target());
    }
    assert_eq!(children.len(), 20);
    assert!(copied <= data.len(), "{copied} of {}", data.len());
}
