mod common;

use std::borrow::Cow;
use std::sync::Arc;

use common::*;
use forensic_rs::prelude::*;
use forensic_rs::utils::testing::{InMemoryVirtualFileSystem, assert_records_conform, collect_run};
use frnsc_shell::{JumpListParserFactory, MAX_JUMPLIST_SIZE, parse_link};

const TIME: u64 = 133_000_000_000_000_000;
const AUTO: &str = "x/5f7b5f1e01b83767.automaticDestinations-ms";
const CUSTOM: &str = "x/9b9cdc69c1c24e2b.customDestinations-ms";

type Items = Vec<ForensicResult<ForensicData>>;

fn run_sources(parser: &JumpListParserFactory, sources: TriageSources) -> Items {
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

fn run(files: Vec<(&str, Vec<u8>)>) -> Items {
    run_with(&JumpListParserFactory::new(), files)
}

fn run_with(parser: &JumpListParserFactory, files: Vec<(&str, Vec<u8>)>) -> Items {
    let fs = files
        .into_iter()
        .fold(InMemoryVirtualFileSystem::new(), |fs, (path, data)| {
            fs.with_file(path, data)
        });
    run_sources(parser, TriageSources::builder().vfs(Arc::new(fs)).build())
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

fn anomalies(record: &ForensicData) -> Vec<String> {
    match record.field("lnk.anomalies") {
        Some(Field::Array(names)) => names.iter().map(ToString::to_string).collect(),
        Some(other) => panic!("{other:?}"),
        None => Vec::new(),
    }
}

/// A link to `path`.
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

fn dest(entry_number: u32, last_access: u64) -> Dest {
    Dest {
        entry_number,
        last_access,
        ..Default::default()
    }
}

fn automatic(entries: &[Dest], streams: &[(&str, &[u8])]) -> Vec<u8> {
    let list = destlist(4, entries);
    let mut all = vec![("DestList", &list[..])];
    all.extend_from_slice(streams);
    cfb(&all)
}

fn one_entry() -> Vec<u8> {
    automatic(&[dest(1, TIME)], &[("1", &link(r"C:\t\a.txt"))])
}

/// An automatic list with one good entry and three storages.
fn with_three_storages() -> Vec<u8> {
    let link = link(r"C:\t\a.txt");
    let mut file = automatic(
        &[dest(1, TIME)],
        &[("1", &link), ("x", &[]), ("y", &[]), ("z", &[])],
    );
    for name in ["x", "y", "z"] {
        let at = dir_entry(&file, name);
        file[at + 66] = 1;
    }
    file
}

#[test]
fn a_list_with_more_storages_than_allowed_gives_no_record() {
    let items = run(vec![(AUTO, with_three_storages())]);
    assert!(oks(&items).is_empty());
    assert!(errs(&items)[0].contains("exceeds limit 2"));
}

#[test]
fn a_raised_storage_limit_reads_the_list() {
    let parser = JumpListParserFactory::new().with_max_storages(3);
    let items = run_with(&parser, vec![(AUTO, with_three_storages())]);
    assert_eq!(oks(&items).len(), 1);
    assert!(errs(&items).iter().any(|e| e.contains("3 storage(s)")));
}

#[test]
fn describes_itself() {
    let parser = JumpListParserFactory::new();
    assert_eq!(parser.descriptor().id, "windows.jumplists");
    assert_eq!(
        parser.descriptor().artifacts.as_ref(),
        &[Artifact::from(WindowsArtifacts::JumpLists)]
    );
    // What a plan can lock. Not the group WindowsUserJumpLists: it names a registry artifact
    // that is not read.
    assert_eq!(
        parser.descriptor().requirements.as_ref(),
        &[
            Requirement::Artifact(ArtifactRef::from_static(
                "WindowsUserAutomaticDestinationsJumpLists"
            )),
            Requirement::Artifact(ArtifactRef::from_static(
                "WindowsUserCustomDestinationsJumpLists"
            )),
        ]
    );
}

#[test]
fn automatic_records() {
    let entry = Dest {
        pin: 0,
        access_count: 7,
        hostname: "desktop-1",
        path: r"C:\other.txt",
        ..dest(26, TIME)
    };
    let file = automatic(&[entry], &[("1a", &link(r"C:\t\a.txt"))]);
    let items = run(vec![(AUTO, file)]);
    assert!(errs(&items).is_empty(), "{:?}", errs(&items));
    let [r] = oks(&items)[..] else {
        panic!("{items:?}")
    };
    for (field, value) in [
        ("jumplist.app_id", "5f7b5f1e01b83767"),
        ("jumplist.kind", "automatic"),
        ("jumplist.hostname", "desktop-1"),
        ("jumplist.path", r"C:\other.txt"),
        (EVENT_ACTION, "file-opened"),
        (FILE_PATH, r"C:\t\a.txt"),
        (FILE_NAME, "a.txt"),
        ("lnk.path_source", "local_path"),
        (ARTIFACT_PATH, AUTO),
        (ARTIFACT_LOCATED_BY, "file_name"),
    ] {
        assert_eq!(text(r, field), Some(value), "{field}");
    }
    assert_eq!(r.field("jumplist.entry_number"), Some(&Field::U64(26)));
    assert_eq!(r.field("jumplist.access_count"), Some(&Field::U64(7)));
    assert_eq!(r.field("jumplist.pinned"), Some(&Field::from(true)));
    assert_eq!(
        r.field(TIMESTAMP),
        Some(&Field::from(ForensicTimestamp::from_win_filetime(TIME)))
    );
    assert!(r.field("jumplist.category").is_none());
    assert!(r.field("jumplist.found_by").is_none());
    assert!(anomalies(r).is_empty());
}

#[test]
fn no_dest_time() {
    let orphan = automatic(&[], &[("2", &link(r"C:\o.txt"))]);
    let undated = automatic(&[dest(1, 0)], &[("1", &link(r"C:\u.txt"))]);
    let custom = custom(&[
        known_category(1),
        named_category("Pinned things", &[link(r"C:\c.txt")]),
        tasks_category(&[link(r"C:\task.exe")]),
    ]);
    let items = run(vec![
        ("a/1.automaticDestinations-ms", orphan),
        ("a/2.automaticDestinations-ms", undated),
        ("a/3.customDestinations-ms", custom),
    ]);
    assert!(errs(&items).is_empty(), "{:?}", errs(&items));
    let records = oks(&items);
    assert_eq!(records.len(), 4);
    for r in &records {
        assert!(r.field(TIMESTAMP).is_none());
        assert_eq!(text(r, EVENT_ACTION), Some("jump-list-entry"));
    }
    for (r, category) in records[2..].iter().zip(["Pinned things", "tasks"]) {
        assert_eq!(text(r, "jumplist.kind"), Some("custom"));
        assert_eq!(text(r, "jumplist.app_id"), Some("3"));
        assert_eq!(text(r, "jumplist.category"), Some(category));
        assert!(r.field("jumplist.entry_number").is_none());
        assert!(r.field("jumplist.pinned").is_none());
    }
}

#[test]
fn destlist_path_fallback() {
    let empty = LinkBuilder::default().build();
    let entries = [
        Dest {
            path: r"C:\lost\gone.txt",
            ..dest(1, TIME)
        },
        Dest {
            path: r"C:\kept\bare.txt",
            ..dest(2, TIME)
        },
    ];
    // Entry 1 has no stream, entry 2 a link with no target, stream 3 no entry.
    let file = automatic(&entries, &[("2", &empty), ("3", &link(r"C:\o.txt"))]);
    let items = run(vec![(AUTO, file)]);
    assert!(errs(&items).is_empty(), "{:?}", errs(&items));
    let records = oks(&items);
    assert_eq!(records.len(), 3);
    for (r, path, name) in [
        (records[0], r"C:\lost\gone.txt", "gone.txt"),
        (records[1], r"C:\kept\bare.txt", "bare.txt"),
    ] {
        assert_eq!(text(r, FILE_PATH), Some(path));
        assert_eq!(text(r, FILE_NAME), Some(name));
        assert_eq!(text(r, "lnk.path_source"), Some("destlist"));
    }
    assert_eq!(anomalies(records[0]), ["missing_link"]);
    assert!(records[0].field(FILE_SIZE).is_none());
    assert!(anomalies(records[1]).is_empty());
    assert_eq!(anomalies(records[2]), ["orphan_link"]);
    assert_eq!(text(records[2], "lnk.path_source"), Some("local_path"));
}

#[test]
fn the_links_own_anomalies_are_kept_and_trailing_data_is_an_err() {
    let padded = LinkBuilder {
        arguments: Some("/c                                        calc"),
        ..Default::default()
    }
    .build();
    let mut hidden = padded.clone();
    hidden.extend_from_slice(b"hidden");
    let file = automatic(&[], &[("1", &hidden)]);
    let items = run(vec![(AUTO, file)]);
    assert_eq!(
        anomalies(oks(&items)[0]),
        ["arguments_padded", "orphan_link"]
    );
    let errors = errs(&items);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].contains("after the link"), "{errors:?}");
    assert!(errors[0].contains(AUTO), "{errors:?}");
}

#[test]
fn a_damaged_link_is_its_record_and_an_err() {
    let mut cut = link(r"C:\a.txt");
    cut.truncate(cut.len() - 4);
    let auto = automatic(&[dest(1, TIME)], &[("1", &cut)]);
    // An unreadable stream of an entry, and one of no entry.
    let bad = automatic(&[dest(1, TIME)], &[("1", &[0; 80]), ("2", &[0; 80])]);
    let custom = custom(&[tasks_category(std::slice::from_ref(&cut))]);
    let items = run(vec![
        ("a/1.automaticDestinations-ms", auto),
        ("a/2.automaticDestinations-ms", bad),
        ("a/3.customDestinations-ms", custom),
    ]);
    let errors = errs(&items);
    let about =
        |file: &str, what: &str| errors.iter().any(|e| e.contains(file) && e.contains(what));
    assert!(about("a/1.automatic", "terminal"), "{errors:?}");
    assert!(about("a/2.automatic", "stream '1'"), "{errors:?}");
    assert!(about("a/2.automatic", "stream '2'"), "{errors:?}");
    assert!(about("a/3.custom", "a link with no end"), "{errors:?}");
    let records = oks(&items);
    assert_eq!(records.len(), 3, "{errors:?}");
    assert_eq!(anomalies(records[1]), ["unreadable_link"]);
}

#[test]
fn link_errors_name_the_entry_and_a_single_one_keeps_its_kind() {
    let mut cut = link(r"C:\a.txt");
    cut.truncate(cut.len() - 4);
    let twice = LinkBuilder {
        extra: vec![block(0xA000_0001, &[]); 2],
        ..Default::default()
    }
    .build();
    let file = automatic(
        &[dest(1, TIME), dest(2, TIME)],
        &[("1", &cut), ("2", &twice)],
    );
    let mut items = run(vec![(AUTO, file)]).into_iter().filter_map(Result::err);
    let expected = parse_link(&cut).unwrap().errors.remove(0);
    let single = items.next().unwrap();
    assert_eq!(single.kind(), expected.kind());
    assert_eq!(single.path().map(FPath::as_str), Some(AUTO));
    let text = single.to_string();
    assert!(text.contains("stream '1'"), "{text}");
    assert!(text.contains(&expected.to_string()), "{text}");
    let several = items.next().unwrap().to_string();
    assert!(several.contains("stream '2': "), "{several}");
    assert!(items.next().is_none());

    let file = custom(&[tasks_category(&[twice])]);
    let several = errs(&run(vec![(CUSTOM, file)]));
    assert!(several[0].contains("entry 1: "), "{several:?}");
}

#[test]
fn a_limit_among_other_link_errors_stays_a_limit() {
    let both = LinkBuilder {
        id_list: Some(vec![vec![3, 0, 0]; 300]),
        extra: vec![block(0xA000_0001, &[]); 2],
        ..Default::default()
    }
    .build();
    let file = automatic(&[dest(1, TIME)], &[("1", &both)]);
    let errors: Vec<_> = run(vec![(AUTO, file)])
        .into_iter()
        .filter_map(Result::err)
        .collect();
    let limits: Vec<_> = errors.iter().filter(|e| e.limit().is_some()).collect();
    assert_eq!((errors.len(), limits.len()), (2, 1), "{errors:?}");
    for error in &errors {
        assert!(error.to_string().contains("stream '1'"), "{error}");
        assert_eq!(error.path().map(FPath::as_str), Some(AUTO));
    }
}

#[test]
fn links_over_the_budget_are_not_missing() {
    let dense = LinkBuilder {
        id_list: Some(vec![vec![3, 0, 0]; 255]),
        ..Default::default()
    }
    .build();
    let names: Vec<String> = (1..=1_000u32).map(|n| format!("{n:x}")).collect();
    let streams: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &dense[..])).collect();
    let dests: Vec<Dest> = (1..=1_000).map(|n| dest(n, TIME)).collect();
    let items = run(vec![(AUTO, automatic(&dests, &streams))]);
    assert!(
        errs(&items)
            .iter()
            .any(|e| e.contains("MAX_JUMPLIST_ITEMS")),
        "{:?}",
        errs(&items).first()
    );
    let records = oks(&items);
    assert_eq!(records.len(), 1_000);
    assert!(records[999].field("lnk.idlist_path").is_none());
    for r in records {
        for lost in ["missing_link", "unreadable_link", "orphan_link"] {
            assert!(!anomalies(r).iter().any(|a| a == lost), "{lost}");
        }
    }
}

#[test]
fn a_repeated_entry_number_is_not_a_missing_link() {
    let file = automatic(
        &[dest(1, TIME), dest(1, TIME)],
        &[("1", &link(r"C:\a.txt"))],
    );
    let items = run(vec![(AUTO, file)]);
    let records = oks(&items);
    assert!(anomalies(records[0]).is_empty());
    assert_eq!(anomalies(records[1]), ["repeated_entry"]);
    assert!(errs(&items)[0].contains("repeated"));
}

#[test]
fn no_orphans_without_a_whole_destlist() {
    let a = link(r"C:\a.txt");
    let unsupported = destlist(2, &[dest(1, TIME)]);
    let mut cut = destlist(4, &[dest(1, TIME), dest(2, TIME)]);
    cut.truncate(cut.len() - 20);
    let streams = |list: &[u8]| cfb(&[("DestList", list), ("1", &a), ("2", &a)]);
    for (file, said) in [
        (streams(&unsupported), "version 2"),
        (streams(&cut), "cut short"),
        (cfb(&[("1", &a), ("2", &a)]), "no DestList"),
    ] {
        let items = run(vec![(AUTO, file)]);
        assert!(errs(&items).iter().any(|e| e.contains(said)), "{items:?}");
        assert_eq!(oks(&items).len(), 2, "{said}");
        for r in oks(&items) {
            assert!(anomalies(r).is_empty(), "{said}: {:?}", anomalies(r));
        }
    }
}

#[test]
fn categories() {
    let a = link(r"C:\a.txt");
    let file = custom(&[
        named_category("tasks", std::slice::from_ref(&a)),
        known_category(1),
        known_category(9),
        tasks_category(&[a]),
    ]);
    let items = run(vec![(CUSTOM, file)]);
    let errors = errs(&items);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].contains("unknown identifier"), "{errors:?}");
    assert!(errors[0].contains('9') && errors[0].contains(CUSTOM));
    let of: Vec<_> = oks(&items)
        .iter()
        .map(|r| {
            (
                text(r, "jumplist.category"),
                text(r, "jumplist.category_type"),
            )
        })
        .collect();
    assert_eq!(
        of,
        [
            (Some("tasks"), Some("custom")),
            (Some("tasks"), Some("tasks"))
        ]
    );
}

/// A known category with identifier `0xFFFFFFFF` was seen in 17 lists of an evidence run, always
/// without entries. Its meaning is undocumented; it is treated as harmless by inference.
#[test]
fn placeholder_category() {
    let items = run(vec![(CUSTOM, custom(&[known_category(u32::MAX)]))]);
    assert!(items.is_empty(), "{items:?}");
}

#[test]
fn placeholder_category_is_not_counted_as_unknown() {
    let file = custom(&[known_category(u32::MAX), known_category(9)]);
    let items = run(vec![(CUSTOM, file)]);
    let errors = errs(&items);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(
        errors[0].contains("1 category(ies) with an unknown identifier, the first 9 "),
        "{errors:?}"
    );
}

/// Entries under the identifier are not what was seen: the structure breaks at their count.
#[test]
fn placeholder_category_with_a_link_is_carved() {
    let mut category = [1u32, u32::MAX, 1].map(u32::to_le_bytes).concat();
    category.extend(LNK_CLASS);
    category.extend(link(r"C:\a.txt"));
    category.extend(FOOTER);
    let items = run(vec![(CUSTOM, custom(&[category]))]);
    let errors = errs(&items);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].contains("category footer"), "{errors:?}");
    let [record] = oks(&items)[..] else {
        panic!("{items:?}")
    };
    assert_eq!(text(record, "jumplist.found_by"), Some("signature"));
    assert_eq!(text(record, "file.path"), Some(r"C:\a.txt"));
}

#[test]
fn carved_entries() {
    let mut file = custom(&[tasks_category(&[link(r"C:\a.txt")])]);
    file[12] = 9; // no such category type
    let fs = InMemoryVirtualFileSystem::new().with_file(CUSTOM, file);
    let sources = TriageSources::builder().vfs(Arc::new(fs)).build();
    let triage = TriageContext::new("HOST", "t");
    let cancellation = CancellationToken::new();
    let ctx = ParseContext::new(&sources, &triage, &cancellation);
    let items = collect_run(JumpListParserFactory::new().open(&ctx).unwrap()).unwrap();
    assert!(!errs(&items).is_empty());
    assert!(errs(&items).iter().all(|e| e.contains(CUSTOM)));
    let [r] = oks(&items)[..] else {
        panic!("{items:?}")
    };
    assert_eq!(text(r, "jumplist.found_by"), Some("signature"));
    assert!(r.field("jumplist.category").is_none());
    let provenance = ctx.provenance_store().get(r.provenance()).unwrap();
    assert_eq!(provenance.recovery, Recovery::Carved);
}

#[test]
fn renamed_file() {
    let items = run(vec![
        ("copy (2).automaticDestinations-ms", one_entry()),
        ("0123456789abcdef0.automaticDestinations-ms", one_entry()),
    ]);
    assert!(errs(&items).is_empty(), "{:?}", errs(&items));
    assert_eq!(oks(&items).len(), 2);
    for r in oks(&items) {
        assert!(r.field("jumplist.app_id").is_none());
        assert_eq!(text(r, "jumplist.kind"), Some("automatic"));
    }
}

#[test]
fn a_named_file_of_another_name_is_read_by_its_content() {
    let parser = JumpListParserFactory::new()
        .with_files(["a.bin", "b.bin", "C.CUSTOMDESTINATIONS-MS"].map(FPathBuf::from));
    let tasks = custom(&[tasks_category(&[link(r"C:\a.txt")])]);
    let items = run_with(
        &parser,
        vec![
            ("a.bin", one_entry()),
            ("b.bin", tasks.clone()),
            ("C.CUSTOMDESTINATIONS-MS", tasks),
            (AUTO, one_entry()),
        ],
    );
    assert!(errs(&items).is_empty(), "{:?}", errs(&items));
    let kinds: Vec<_> = oks(&items)
        .iter()
        .map(|r| {
            assert_eq!(text(r, ARTIFACT_LOCATED_BY), Some("caller"));
            (
                text(r, ARTIFACT_PATH).unwrap(),
                text(r, "jumplist.kind").unwrap(),
                text(r, "jumplist.app_id"),
            )
        })
        .collect();
    assert_eq!(
        kinds,
        [
            ("C.CUSTOMDESTINATIONS-MS", "custom", Some("c")),
            ("a.bin", "automatic", None),
            ("b.bin", "custom", None),
        ]
    );
}

#[test]
fn folders_and_empty_selections() {
    let files = || {
        vec![
            ("a/1.automaticDestinations-ms", one_entry()),
            (AUTO, one_entry()),
        ]
    };
    let parser = JumpListParserFactory::new().with_folders([FPathBuf::from("a")]);
    assert_eq!(run_with(&parser, files()).len(), 1);
    let parser = JumpListParserFactory::new().with_files([]);
    assert!(run_with(&parser, files()).is_empty());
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
    Arc::new(
        SliceCatalog::new(vec![
            def(
                "WindowsUserAutomaticDestinationsJumpLists",
                &[Cow::Borrowed(
                    r"%%users.appdata%%\Microsoft\Windows\Recent\AutomaticDestinations\*.automaticDestinations-ms",
                )],
            ),
            def(
                "WindowsUserCustomDestinationsJumpLists",
                &[Cow::Borrowed(
                    r"%%users.appdata%%\Microsoft\Windows\Recent\CustomDestinations\*.customDestinations-ms",
                )],
            ),
        ])
        .unwrap(),
    )
}

#[test]
fn both_definitions_label() {
    let recent = "Users/bob/AppData/Roaming/Microsoft/Windows/Recent";
    let auto = format!("{recent}/AutomaticDestinations/1.automaticDestinations-ms");
    let tasks = format!("{recent}/CustomDestinations/2.customDestinations-ms");
    let fs = InMemoryVirtualFileSystem::new()
        .with_file(auto.as_str(), one_entry())
        .with_file(
            tasks.as_str(),
            custom(&[tasks_category(&[link(r"C:\a.txt")])]),
        )
        .with_file("z/3.automaticDestinations-ms", one_entry());
    let sources = TriageSources::builder()
        .vfs(Arc::new(fs))
        .catalog(catalog())
        .build();
    let items = run_sources(&JumpListParserFactory::new(), sources);
    assert!(errs(&items).is_empty(), "{:?}", errs(&items));
    let labels: Vec<_> = oks(&items)
        .iter()
        .map(|r| {
            (
                text(r, ARTIFACT_LOCATED_BY).unwrap(),
                text(r, ARTIFACT_DEFINITION),
                text(r, USER_NAME),
            )
        })
        .collect();
    assert_eq!(
        labels,
        [
            (
                "location",
                Some("WindowsUserAutomaticDestinationsJumpLists"),
                Some("bob")
            ),
            (
                "location",
                Some("WindowsUserCustomDestinationsJumpLists"),
                Some("bob")
            ),
            ("file_name", None, None),
        ]
    );
}

#[test]
fn one_bad_file_is_one_err() {
    let big = vec![0; MAX_JUMPLIST_SIZE + 100_000];
    let items = run(vec![
        ("a.automaticDestinations-ms", one_entry()),
        ("b.automaticDestinations-ms", vec![0; 16]),
        ("c.customDestinations-ms", vec![0; 4]),
        ("d.customDestinations-ms", big),
        ("e.automaticDestinations-ms", one_entry()),
    ]);
    assert_eq!(oks(&items).len(), 2);
    let errors = errs(&items);
    assert_eq!(errors.len(), 3, "{errors:?}");
    for (error, name) in errors.iter().zip(["b.automatic", "c.custom", "d.custom"]) {
        assert!(error.contains(name), "{errors:?}");
    }
    // No more than one byte over the limit is read.
    let read = (MAX_JUMPLIST_SIZE + 1).to_string();
    assert!(errors[2].contains(&read), "{errors:?}");
}
