mod common;

use std::sync::Arc;

use common::*;
use forensic_rs::capabilities::{
    AccessContext, AccessDecision, AccessPolicy, AccessRequest, AuthorizedVirtualFileSystem,
    CapabilityError, CapabilityErrorKind, CapabilityValue, HookedProvider, PageRequest,
    ResourceProvider, VfsProvider,
};
use forensic_rs::prelude::*;
use forensic_rs::utils::testing::InMemoryVirtualFileSystem;
use frnsc_shell::{JumpListHook, LnkHook, MAX_LNK_SIZE};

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
    let dest = |entry_number| Dest {
        entry_number,
        ..Default::default()
    };
    let data = destlist(3, &[dest(1), dest(2)]);
    cfb(&[
        ("DestList", &data),
        ("1", &link(r"C:\a.txt")),
        ("2", &link(r"C:\b.txt")),
    ])
}

fn fs() -> Arc<dyn FileSystem> {
    let mut broken = link(r"C:\a.txt");
    broken[4] ^= 0xFF;
    let customs = custom(&[named_category("mine", &[link(r"C:\c.txt")])]);
    Arc::new(
        InMemoryVirtualFileSystem::new()
            .with_file("x/a.LNK", link(r"C:\a.txt"))
            .with_file("x/b.txt", link(r"C:\a.txt"))
            .with_file("x/bad.lnk", broken)
            .with_file(AUTO, automatic())
            .with_file(CUSTOM, customs)
            .with_file("x/bad.customDestinations-ms", vec![9; 64])
            .with_file("x/bad.automaticDestinations-ms", vec![9; 64]),
    )
}

fn hooked(provider: Arc<dyn FileSystem>, own: Arc<dyn FileSystem>) -> HookedProvider<VfsProvider> {
    HookedProvider::new(VfsProvider::new(provider))
        .with_hook(LnkHook::new(own.clone()))
        .unwrap()
        .with_hook(JumpListHook::new(own))
        .unwrap()
}

fn provider() -> HookedProvider<VfsProvider> {
    let fs = fs();
    hooked(fs.clone(), fs)
}

fn names(provider: &dyn ResourceProvider, path: &str) -> Vec<String> {
    let entries = provider.children(path, &CancellationToken::new()).unwrap();
    entries.into_iter().map(|entry| entry.name).collect()
}

fn read(provider: &dyn ResourceProvider, path: &str) -> Result<CapabilityValue, CapabilityError> {
    provider
        .read(path, &CancellationToken::new())
        .map(CapabilityValue::from)
}

fn text(provider: &dyn ResourceProvider, path: &str) -> String {
    let value = read(provider, path).unwrap();
    value.as_text().unwrap().to_string()
}

#[test]
fn a_link_lists_its_fields_and_reads_them() {
    let provider = provider();
    assert_eq!(names(&provider, "x/a.LNK"), ["[lnk]"]);
    let fields = names(&provider, r"x/a.LNK\[lnk]");
    assert!(fields.iter().any(|name| name == "file.path"), "{fields:?}");
    assert!(fields.iter().any(|name| name == "lnk.local_path"));
    assert!(!fields.iter().any(|name| name.starts_with("artifact.")));
    assert_eq!(text(&provider, r"x/a.LNK\[lnk]\file.path"), r"C:\a.txt");
    assert_eq!(text(&provider, "x/a.LNK/[lnk]/file.path"), r"C:\a.txt");
}

#[test]
fn a_jump_list_lists_its_entries_and_their_fields() {
    let provider = provider();
    assert_eq!(names(&provider, AUTO), ["[jumplist]"]);
    let root = format!(r"{AUTO}\[jumplist]");
    assert_eq!(names(&provider, &root), ["0", "1"]);
    let fields = names(&provider, &format!(r"{root}\1"));
    assert!(fields.iter().any(|name| name == "jumplist.entry_number"));
    assert_eq!(
        text(&provider, &format!(r"{root}\0\file.path")),
        r"C:\a.txt"
    );
    assert_eq!(
        text(&provider, &format!(r"{root}\1\file.path")),
        r"C:\b.txt"
    );

    let root = format!(r"{CUSTOM}\[jumplist]");
    assert_eq!(names(&provider, &root), ["0"]);
    assert_eq!(
        text(&provider, &format!(r"{root}\0\file.path")),
        r"C:\c.txt"
    );
    assert_eq!(
        text(&provider, &format!(r"{root}\0\jumplist.category")),
        "mine"
    );
}

#[test]
fn other_files_have_no_hook_entry() {
    let provider = provider();
    for path in [
        "x/b.txt",
        "x/bad.lnk",
        "x/bad.customDestinations-ms",
        "x/bad.automaticDestinations-ms",
    ] {
        let listed = provider.children(path, &CancellationToken::new());
        assert!(listed.map_or(true, |entries| entries.is_empty()), "{path}");
        let hook = if path.ends_with("lnk") || path.ends_with("txt") {
            "lnk"
        } else {
            "jumplist"
        };
        let error = read(&provider, &format!(r"{path}\[{hook}]\file.path")).unwrap_err();
        assert_eq!(error.kind, CapabilityErrorKind::NotFound, "{path}");
    }
}

#[test]
fn pages_say_where_they_are() {
    let provider = provider();
    let token = CancellationToken::new();
    for path in [
        r"x/a.LNK\[lnk]".to_string(),
        format!(r"{AUTO}\[jumplist]"),
        format!(r"{AUTO}\[jumplist]\0"),
    ] {
        let all = names(&provider, &path);
        let first = provider
            .children_page(&path, PageRequest::new(0, 1), &token)
            .unwrap();
        assert_eq!(first.total, all.len() as u64, "{path}");
        assert_eq!(first.entries.len(), 1);
        assert_eq!(first.entries[0].name, all[0]);
        assert_eq!(first.next_offset, Some(1));
        let rest = provider
            .children_page(&path, PageRequest::new(1, u64::MAX), &token)
            .unwrap();
        assert_eq!(rest.entries.len(), all.len() - 1);
        assert_eq!(rest.next_offset, None);
        let past = provider
            .children_page(&path, PageRequest::new(u64::MAX, 1), &token)
            .unwrap();
        assert!(past.entries.is_empty());
        assert_eq!(past.next_offset, None);
    }
}

#[test]
fn what_is_not_there_is_not_found() {
    let provider = provider();
    let jumplist = format!(r"{AUTO}\[jumplist]");
    for path in [
        r"x/a.LNK\[lnk]".to_string(),
        r"x/a.LNK\[lnk]\no.such".to_string(),
        r"x/a.LNK\[lnk]\file.path\deeper".to_string(),
        jumplist.clone(),
        format!(r"{jumplist}\0"),
        format!(r"{jumplist}\2\file.path"),
        format!(r"{jumplist}\00\file.path"),
        format!(r"{jumplist}\99999999999999999999999\file.path"),
        format!(r"{jumplist}\0\no.such"),
    ] {
        let error = read(&provider, &path).unwrap_err();
        assert_eq!(error.kind, CapabilityErrorKind::NotFound, "{path}");
    }
    let token = CancellationToken::new();
    for path in [
        r"x/a.LNK\[lnk]\no.such".to_string(),
        format!(r"{jumplist}\2"),
    ] {
        let error = provider.children(&path, &token).unwrap_err();
        assert_eq!(error.kind, CapabilityErrorKind::NotFound, "{path}");
        let error = provider.metadata(&path, &token).unwrap_err();
        assert_eq!(error.kind, CapabilityErrorKind::NotFound, "{path}");
    }
    assert!(names(&provider, r"x/a.LNK\[lnk]\file.path").is_empty());
    assert!(provider.metadata(&jumplist, &token).is_ok());
}

#[test]
fn what_could_not_be_read_is_listed() {
    let cut = link(r"C:\a.txt");
    let cut = cut[..cut.len() - 4].to_vec();
    let lists = cfb(&[("1", &cut), ("2", &[0; 8])]);
    let fs: Arc<dyn FileSystem> = Arc::new(InMemoryVirtualFileSystem::new().with_file(AUTO, lists));
    let provider = hooked(fs.clone(), fs);
    let root = format!(r"{AUTO}\[jumplist]");
    assert_eq!(names(&provider, &root), ["0", "jumplist.errors"]);
    let errors = read(&provider, &format!(r"{root}\jumplist.errors")).unwrap();
    assert!(format!("{errors:?}").contains("DestList"), "{errors:?}");
    assert!(format!("{errors:?}").contains("stream '2'"), "{errors:?}");
    let fields = names(&provider, &format!(r"{root}\0"));
    assert!(fields.iter().any(|name| name == "lnk.errors"), "{fields:?}");
}

#[test]
fn a_hook_opens_as_many_storages_as_it_is_set_to() {
    let data = destlist(
        3,
        &[Dest {
            entry_number: 1,
            ..Default::default()
        }],
    );
    let mut file = cfb(&[
        ("DestList", &data),
        ("1", &link(r"C:\a.txt")),
        ("x", &[]),
        ("y", &[]),
        ("z", &[]),
    ]);
    for name in ["x", "y", "z"] {
        let at = dir_entry(&file, name);
        file[at + 66] = 1;
    }
    let fs: Arc<dyn FileSystem> = Arc::new(InMemoryVirtualFileSystem::new().with_file(AUTO, file));
    let entry = |hook: JumpListHook| {
        forensic_rs::capabilities::ProviderHook::read_virtual(
            &hook,
            AUTO,
            r"0\file.path",
            &CancellationToken::new(),
        )
    };
    assert!(entry(JumpListHook::new(fs.clone())).is_err());
    assert!(entry(JumpListHook::new(fs).with_max_storages(3)).is_ok());
}

#[test]
fn a_cancelled_request_stops() {
    let provider = provider();
    let token = CancellationToken::new();
    token.cancel();
    let path = format!(r"{AUTO}\[jumplist]");
    let error = provider.children(&path, &token).unwrap_err();
    assert_eq!(error.kind, CapabilityErrorKind::Cancelled);
    let hook = LnkHook::new(fs());
    let error = forensic_rs::capabilities::ProviderHook::read_virtual(
        &hook,
        "x/a.LNK",
        "file.path",
        &token,
    )
    .unwrap_err();
    assert_eq!(error.kind, CapabilityErrorKind::Cancelled);
}

#[test]
fn a_file_that_cannot_be_decoded_says_why() {
    // Its first bytes are a link's, the rest is past the limit.
    let mut huge = link(r"C:\a.txt");
    huge.resize(MAX_LNK_SIZE + 1, 0);
    // A compound file signature and nothing else.
    let mut empty = automatic();
    empty.truncate(64);
    let fs: Arc<dyn FileSystem> = Arc::new(
        InMemoryVirtualFileSystem::new()
            .with_file("x/huge.lnk", huge)
            .with_file(AUTO, empty),
    );
    let provider = hooked(fs.clone(), fs);
    let error = read(&provider, r"x/huge.lnk\[lnk]\file.path").unwrap_err();
    assert_eq!(error.kind, CapabilityErrorKind::Unavailable);
    let limit = MAX_LNK_SIZE.to_string();
    assert!(error.to_string().contains(&limit), "{error}");
    let error = read(&provider, &format!(r"{AUTO}\[jumplist]\0\file.path")).unwrap_err();
    assert_ne!(error.kind, CapabilityErrorKind::NotFound);
    assert!(!error.to_string().ends_with("operation failed"), "{error}");
}

/// Every path but those of links and Jump Lists.
struct NoArtifacts;

impl AccessPolicy for NoArtifacts {
    fn evaluate(&self, _: &AccessContext, request: &AccessRequest<'_>) -> AccessDecision {
        let denied = request
            .target
            .is_some_and(|path| path.ends_with(".LNK") || path.ends_with("Destinations-ms"));
        if denied {
            AccessDecision::Deny
        } else {
            AccessDecision::Allow
        }
    }
}

struct Everything;

impl AccessPolicy for Everything {
    fn evaluate(&self, _: &AccessContext, _: &AccessRequest<'_>) -> AccessDecision {
        AccessDecision::Allow
    }
}

#[test]
fn a_denied_filesystem_is_refused() {
    fn guarded(policy: impl AccessPolicy + 'static) -> Arc<dyn FileSystem> {
        Arc::new(AuthorizedVirtualFileSystem::new(
            fs(),
            Arc::new(policy),
            AccessContext::new("analyst", "tenant"),
            "evidence",
        ))
    }
    let token = CancellationToken::new();
    let denied = guarded(NoArtifacts);
    let allowed = guarded(Everything);
    let paths = [
        r"x/a.LNK\[lnk]\file.path".to_string(),
        format!(r"{AUTO}\[jumplist]\0\file.path"),
    ];
    // The provider's filesystem and the hook's, or the hook's alone.
    for provider in [
        hooked(denied.clone(), denied.clone()),
        hooked(fs(), denied.clone()),
    ] {
        for path in &paths {
            let errors = [
                read(&provider, path).unwrap_err(),
                provider.children(path, &token).unwrap_err(),
                provider.metadata(path, &token).unwrap_err(),
            ];
            for error in errors {
                assert_ne!(error.kind, CapabilityErrorKind::NotFound, "{path}: {error}");
                // The refusal does not say more than the caller asked about.
                assert!(!error.to_string().contains("x/"), "{path}: {error}");
            }
        }
    }
    // The same paths, allowed: the policy is what refuses above.
    let provider = hooked(allowed.clone(), allowed);
    for path in &paths {
        assert!(read(&provider, path).is_ok(), "{path}");
        assert!(provider.children(path, &token).is_ok(), "{path}");
        assert!(provider.metadata(path, &token).is_ok(), "{path}");
    }
}
