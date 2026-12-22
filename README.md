# frnsc-shell

Windows shell data: shell items, the building block of ShellBags, shortcuts (`.lnk`) and Jump
Lists. Pure Rust, no Windows APIs.

**Implements:** `ArtifactParserFactory` for shortcuts (`windows.lnk`) and Jump Lists
(`windows.jumplists`), and `FormatFactory` openers and `ProviderHook`s for both.

Built on [`forensic-rs`](https://github.com/ForensicRS/forensic-rs). The decoder is a pure
function over bytes, so it runs the same on a live system, a parsed image or a test fixture.

## Usage

```rust
use frnsc_shell::parse_shell_item;

// A volume item: size, class type 0x2F, then the drive letter.
let item = parse_shell_item(&[0x07, 0x00, 0x2F, b'C', b':', b'\\', 0x00])?;
assert_eq!(item.name(), r"C:\");
# Ok::<(), forensic_rs::err::ForensicError>(())
```

## The `windows.lnk` parser

`LnkParserFactory::new()` reads every `*.lnk` on the source. `with_folders` and `with_files`
narrow that; an empty list selects nothing. Fields are declared in `LNK_FIELDS`;
`lnk.drive_type` is the raw `DRIVE_*` number and `lnk.volume_serial` is 8 upper-case hex digits.

## The `windows.jumplists` parser

`JumpListParserFactory::new()` reads every `*.automaticDestinations-ms` and
`*.customDestinations-ms` on the source, one record per entry, and is narrowed the same way as
the LNK parser. A file given to `with_files` under another name is read as the kind its content
starts as. Fields are declared in `JUMPLIST_FIELDS`.

Besides the link's own, `lnk.anomalies` holds `missing_link` (a `DestList` entry with no stream),
`unreadable_link` (its stream could not be read), `repeated_entry` (a number `DestList` already
listed) and `orphan_link` (a link that a `DestList` read in full does not list).
`jumplist.category_type` is `custom` for a category the application named and `tasks` for its
built-in list.

## Opening one file

`LnkFormatFactory`, `AutomaticDestinationsFormatFactory` and `CustomDestinationsFormatFactory`
plug into a `MountResolver`. A link's attributes are its record fields, plus `lnk.errors`; a Jump
List has one child link per entry, `jumplist.kind`, `jumplist.app_id` and `jumplist.errors`. The
automatic destinations opener is named `frnsc-jumplist-automatic-destinations`, so that it wins
over frnsc-ole's object opener.

The openers also stay within the resolver's `Limits::materialize_in_memory_limit`: with the
default limits, a Jump List over 32 MiB is not mounted as an object. The `windows.jumplists`
parser reads up to 64 MiB.

The automatic destinations probe reads only the header and the directory of a compound file. It
takes one with a `DestList` in its root, no storage, and no stream but those of a Jump List
(entry numbers and `DestListPropertyStore`); any other is left to the openers of its own format,
though `windows.jumplists` still reads it if its name says so. A
mounted object is held in memory: a link its fields; a Jump List the whole file (an automatic one
with its parsed directory), one segment per link and at most 100 error lines. The resolver's cache
charges it the file's size only.

## Browsing one file

`LnkHook` and `JumpListHook` attach to a `HookedProvider`: `a.lnk/[lnk]/file.path`, or
`x.automaticDestinations-ms/[jumplist]/0/file.path`. Build them with the **same access-checked
filesystem** as the provider: they read the file through it. Each request reads and decodes the
whole file again.

## What is and is not read

**Read:** the link header, `LinkTargetIDList`, `LinkInfo`, `StringData` and the tracker,
environment, icon environment, Darwin and known folder blocks; `DestList` versions 1, 3 and 4 with
the link streams of an automatic list; the named and tasks categories of a custom list, and links
found by signature where its structure breaks.

**Not read, or only partly:**

- Other extra data blocks (console, property store, shim, the second ID list and so on) are kept as
  signature and size.
- Records do not carry the icon environment, Darwin or known folder values, the header's
  attributes, show command, hotkey and icon index, the times of the single shell items, or the
  droid and birth droid GUIDs of the tracker block and of `DestList`. The library has them on
  `ShellLink` and `DestEntry`.
- Single-byte strings are read as Latin-1: the files do not name their code page.
- A `DestList` of another version is an error; the link streams are still read.
- The frequent and recent categories of a custom list only name the system's lists and hold no
  links.
- Nothing is recovered from slack: bytes after a link are reported, not decoded. Deleted files and
  streams are not searched for.
- The application behind a Jump List is not named, only its `jumplist.app_id`.

## Testing

Fixtures are built by test code; the repository holds no evidence.

```sh
# Fuzzing (nightly and cargo-fuzz): id_list, lnk, destlist, automatic, custom. The corpus is not committed.
cargo +nightly fuzz run lnk -- -max_total_time=600

# Both parsers over your own collections: counts of records, errors and anomalies.
FRNSC_SHELL_EVIDENCE=/path/to/collection cargo test --release --test evidence -- --ignored --nocapture
```

## License

MIT
