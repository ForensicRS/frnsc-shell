# Backlog and checks

## Evidence run, 2026-12-22

`tests/evidence.rs` over the `.lnk` and Jump List files of two collections of the evidence store
(one of them the triage and disk collections of several hosts).

| | first collection | second |
|---|---|---|
| `.lnk` files / `windows.lnk` records | 461 / 461 | 36 / 36 |
| link streams and link headers / `windows.jumplists` records | 282 / 282 | 47 / 47 |
| errors before the fix | 19 | 1 |
| errors after | 3 | 0 |
| records with `lnk.anomalies` | 0 | 0 |

The stream count is `7z l` over the automatic lists plus the link signatures in the custom ones.

- 17 errors were "category(ies) with an unknown identifier" for the identifier `0xFFFFFFFF`.
  It was seen in 17 lists of this run, always in a known category without entries. Its meaning is
  undocumented: we infer that it is harmless and no longer report it.
- The 3 errors left are "N bytes after the link" in streams of automatic lists. The bytes are
  the end of an earlier, longer link (path text, tracker block, property store, terminal
  block): the stream was not shortened when the link was rewritten. The error is correct.

Run again after the final review's fixes: the same counts of records, errors and fields. The
opener's probe takes every automatic list that has a `DestList` (77 of 85 and 11 of 11; the other
8 have none). Every stream in the store's 160 automatic lists, listed by name with `7z l`, is
`DestList` or an entry number.

## Fuzzing, 2026-12-22

`cargo +nightly fuzz run <target> -- -max_total_time=600 -timeout=20 -max_len=65536` (cargo-fuzz
0.13.2), from synthetic seeds. The first four targets ran in parallel; `automatic`, which goes
through `frnsc_ole`, ran later, after the final review's fixes to the `LinkInfo` strings and the
limits. The other four were not run again after them.

| Target | Runs in 10 minutes | Findings |
|---|---|---|
| `id_list` | 3,792,072 | none |
| `lnk` | 3,969,645 | none |
| `destlist` | 3,357,405 | none |
| `custom` | 1,047,562 | none |
| `automatic` | 3,442,756 | none |

## Spot check against third-party tools, 2026-12-22

Tools run as black boxes: LnkParse3 1.7.0, dissect.target 3.25.2.dev106 and `7z`.

- **10 links** (LnkParse3), spread over the path sources: `file.size`, `file.created`,
  `file.mtime`, `file.accessed`, `lnk.local_path`, `lnk.relative_path`, `lnk.arguments`,
  `lnk.working_dir`, `lnk.icon_location`, `lnk.description`, `lnk.volume_serial`,
  `lnk.machine_id` and whether there is a drive type: no difference.
- **3 Jump Lists** (2 automatic with 14 and 12 entries, 1 custom with 5): `7z` and LnkParse3
  read the same number of link streams as we do in the automatic ones. Every link dissect
  returned with a header matches one of ours in `file.created`, `file.mtime`, `file.size`,
  `lnk.arguments` and `lnk.local_path` (12, 6 and 5). Difference: dissect returned fewer links
  with a header for the automatic lists (12 of 14 and 6 of 12), and also headerless items.
- **Not compared:** the `DestList` fields (`jumplist.*`), which neither tool returned (see
  below), and anything against the EZ tools (LECmd and JLECmd were not available).

## `DestList` cross-check, 2026-12-23

`parse_automatic` against plaso 20261027 (`log2timeline --parsers olecf`) over the 85 automatic
lists of the first collection above. Both gave the same 220 entries (same file and entry number),
none only on one side.

- Time at offset 100 (our `last_access`, the record's `@timestamp`), path, pinned state, hostname
  and file droid agree on all 220. plaso rounds to the nearest microsecond where we keep the
  100 ns value, which accounts for every time that looked different (135).
- plaso calls that time "Content Modification Time". The check shows both read the same value, not
  what Windows means by it.
- Covered: `DestList` versions 3 (3 lists) and 4 (58). No version 1 (Windows 7) sample. 16 more
  lists have an empty `DestList` and 8 no stream at all.
- Not compared: the access count, the other three droids, and the custom categories.

## To do

- Read the remnant of an earlier link after a stream's link: it can name an earlier target.
- `JumpListHook` (and `LnkHook`) reads and decodes the whole file again on every request, up to
  64 MiB for one field. Must be solved (a bounded cache, or decoding one entry) before a server
  uses the hooks.
- A truncated link in the carved part of a custom list may absorb the next link's extra blocks:
  the re-read past the next header can take them, the tracker block (machine, droids) included, as
  its own. Tell such a link apart, or stop its extra data at the next header.
- Read `DestListPropertyStore`. The probe accepts the stream, but `parse_automatic` reports it as
  a stream not named by an entry number. No list of the evidence store has one.
- The parsers list every matching file before reading the first, so that list grows with the
  evidence.
