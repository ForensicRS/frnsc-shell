//! Both parsers over real collections, from `FRNSC_SHELL_EVIDENCE`: one or more folders,
//! separated like `PATH`. Prints counts only; `FRNSC_SHELL_EVIDENCE_PATHS` also prints the file
//! behind each error and anomaly, which may name people: keep that output with the evidence.
//!
//! `cargo test --release --test evidence -- --ignored --nocapture`

use std::collections::BTreeMap;
use std::sync::Arc;

use forensic_rs::core::fs::walk::WalkOptions;
use forensic_rs::core::fs::{ChRootFileSystem, StdVirtualFS};
use forensic_rs::core::limits::{Limits, MemorySpillStore};
use forensic_rs::core::locator::{EvidenceLocator, LocatorSegment};
use forensic_rs::prelude::*;
use forensic_rs::utils::testing::collect_run;
use frnsc_shell::{AutomaticDestinationsFormatFactory, JumpListParserFactory, LnkParserFactory};

/// How often each key was seen.
#[derive(Default)]
struct Counts(BTreeMap<String, usize>);

impl Counts {
    fn add(&mut self, key: impl Into<String>) {
        *self.0.entry(key.into()).or_default() += 1;
    }

    fn print(&self, title: &str) {
        println!("  {title}:");
        for (key, count) in &self.0 {
            println!("    {count:6}  {key}");
        }
    }
}

/// The message without what differs from file to file or is the evidence's own text: its path,
/// what it quotes (stream names) and its numbers.
fn message(error: &ForensicError) -> String {
    let mut text = error.to_string();
    if let Some(path) = error.path() {
        text = text.replace(path.as_str(), "<path>");
    }
    let text = mask_quoted(mask_quoted(text, '\''), '"');
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '0'..='9' if out.ends_with('N') => {}
            '0'..='9' => out.push('N'),
            c => out.push(c),
        }
    }
    out
}

/// Everything from the first `quote` to the last one as one mask: a quoted name may hold quotes.
fn mask_quoted(text: String, quote: char) -> String {
    match (text.find(quote), text.rfind(quote)) {
        (Some(first), Some(last)) if first < last => {
            format!("{}<quoted>{}", &text[..first], &text[last + 1..])
        }
        _ => text,
    }
}

#[test]
fn quoted_text_is_masked() {
    let error = ForensicError::invalid_format("JumpList", "stream 'a'b 7': 12 bytes".to_string());
    let text = message(&error);
    assert!(text.ends_with("stream <quoted>: N bytes"), "{text}");
}

fn run(fs: &Arc<dyn FileSystem>, parser: &dyn ArtifactParserFactory, paths: bool) {
    let sources = TriageSources::builder().vfs(fs.clone()).build();
    let triage = TriageContext::new("HOST", "evidence");
    let cancellation = CancellationToken::new();
    let ctx = ParseContext::new(&sources, &triage, &cancellation);
    let items = collect_run(parser.open(&ctx).unwrap()).unwrap();

    let mut records = 0;
    let (mut errors, mut anomalies, mut fields) =
        (Counts::default(), Counts::default(), Counts::default());
    for item in &items {
        match item {
            Ok(record) => {
                records += 1;
                for field in parser.descriptor().fields.iter() {
                    if record.field(field.name).is_some() {
                        fields.add(field.name);
                    }
                }
                if let Some(Field::Array(names)) = record.field("lnk.anomalies") {
                    for name in names {
                        anomalies.add(name.to_string());
                        if paths {
                            let at = record.field("artifact.path");
                            println!("anomaly {name}: {at:?}");
                        }
                    }
                }
            }
            Err(error) => {
                errors.add(message(error));
                if paths {
                    println!("error: {error}");
                }
            }
        }
    }
    println!(
        "{}: {records} records, {} errors",
        parser.descriptor().id,
        items.len() - records
    );
    errors.print("errors by message");
    anomalies.print("anomalies");
    fields.print("records with each field");
}

/// How the opener's probe scores the automatic lists on `fs`.
fn probes(fs: &Arc<dyn FileSystem>) {
    let mut scores = Counts::default();
    for entry in fs.walk(FPath::new(""), &WalkOptions::default()) {
        let Ok(entry) = entry else {
            scores.add("not listed");
            continue;
        };
        let name = entry.path.as_str().to_ascii_lowercase();
        if entry.file_type != VFileType::File || !name.ends_with(".automaticdestinations-ms") {
            continue;
        }
        let mut file = fs.open(entry.path.as_path()).unwrap();
        let locator = EvidenceLocator::root().push(LocatorSegment::Path(entry.path));
        let (limits, spill) = (Limits::default(), MemorySpillStore::default());
        let token = CancellationToken::new();
        let ctx = MountContext::new(fs, &locator, &limits, 0, &spill, None, &token);
        let score = AutomaticDestinationsFormatFactory.probe(file.as_mut(), &ctx);
        scores.add(format!("{:?}", score.unwrap()));
    }
    scores.print("automatic lists by probe score");
}

#[test]
#[ignore = "needs FRNSC_SHELL_EVIDENCE"]
fn evidence() {
    let folders = std::env::var_os("FRNSC_SHELL_EVIDENCE").expect("FRNSC_SHELL_EVIDENCE");
    let paths = std::env::var_os("FRNSC_SHELL_EVIDENCE_PATHS").is_some();
    for (index, root) in std::env::split_paths(&folders).enumerate() {
        assert!(root.is_dir(), "not a folder");
        println!("== folder {index}");
        let root = FPathBuf::from(root.to_string_lossy().as_ref());
        let fs: Arc<dyn FileSystem> =
            Arc::new(ChRootFileSystem::new(root, Arc::new(StdVirtualFS::new())));
        run(&fs, &LnkParserFactory::new(), paths);
        run(&fs, &JumpListParserFactory::new(), paths);
        probes(&fs);
    }
}
