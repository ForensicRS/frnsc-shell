mod common;

use std::io::{Read, SeekFrom};
use std::sync::Arc;

use common::*;
use forensic_rs::core::limits::{Limits, MemorySpillStore};
use forensic_rs::core::locator::{EvidenceLocator, LocatorSegment};
use forensic_rs::prelude::*;
use forensic_rs::utils::testing::InMemoryVirtualFileSystem;
use frnsc_shell::{
    AutomaticDestinationsFormatFactory, CustomDestinationsFormatFactory, LnkFormatFactory,
    MAX_LNK_SIZE, parse_link,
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
    let fs = memory(&[(AUTO, automatic())]);
    let locator = EvidenceLocator::root().push(LocatorSegment::Path(FPathBuf::from(AUTO)));
    let file = fs.open(FPath::new(AUTO)).unwrap();
    let mounted = resolver
        .resolve(&fs, &locator, file, None, &CancellationToken::new())
        .unwrap();
    assert_eq!(mounted.as_object().unwrap().kind(), "jumplist");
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
