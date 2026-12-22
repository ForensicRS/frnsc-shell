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

## Fuzzing, 2026-12-22

`cargo +nightly fuzz run <target> -- -max_total_time=600 -timeout=20 -max_len=65536` (cargo-fuzz
0.13.2), the four targets in parallel, from synthetic seeds.

| Target | Runs in 10 minutes | Findings |
|---|---|---|
| `id_list` | 3,792,072 | none |
| `lnk` | 3,969,645 | none |
| `destlist` | 3,357,405 | none |
| `custom` | 1,047,562 | none |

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
- **Not compared:** the `DestList` fields (`jumplist.*`), which neither tool returned, and
  anything against the EZ tools (LECmd and JLECmd were not available).

## To do

- Read the remnant of an earlier link after a stream's link: it can name an earlier target.
- Fuzz `parse_automatic` (the compound file path); the targets cover the four decoders that take
  a byte slice of their own format.
- The parsers list every matching file before reading the first, so that list grows with the
  evidence.
