# frnsc-shell Agent Guide

## Project Overview

frnsc-shell decodes Windows shell data: shell items, LNK files and Jump Lists, with the
`windows.lnk` and `windows.jumplists` `forensic-rs` parsers, format openers and provider hooks.
It holds the ecosystem's only shell item decoder.

**Depends on:** [`forensic-rs`](https://github.com/ForensicRS/forensic-rs) 0.14 and
[`frnsc-ole`](https://github.com/ForensicRS/frnsc-ole) 0.1. Add no other dependency.

## Review discipline

Apply the `forensic-rs-tool-review` skill (copied into `.claude/skills/`) to every change here.

## Module structure

- `src/item.rs`: `ShellItem` and friends, `parse_shell_item`, known folders, FAT times.
- `src/error.rs`: naming the part and the file in an error without changing its kind.
- `src/idlist.rs`: `parse_id_list` (ITEMIDLIST walk) and `push_segment` (path joining).
- `src/lnk/`: `parse_link` and `ShellLink`: `header.rs`, `linkinfo.rs`, `strings.rs`,
  `extra.rs` (extra data blocks), `target.rs` (target choice, anomalies).
- `src/jumplist/`: `destlist.rs` (the `DestList` stream), `directory.rs` (the compound
  file directory walk that guards `OleFile::parse` and serves the probe), `automatic.rs`
  (`*.automaticDestinations-ms`, over `frnsc_ole::OleFile`), `custom.rs`
  (`*.customDestinations-ms`, with a signature search where the structure breaks).
- `src/open/`: `format.rs` (the `FormatFactory` openers), `hook.rs` (`LnkHook`, `JumpListHook`).
- `src/parser/`: `find.rs` (which files a parser reads), `record.rs` (shared record fields),
  `lnk.rs` (`windows.lnk`), `jumplist.rs` (`windows.jumplists`).

## Error handling

Use `ForensicResult<T>`/`ForensicError`. Input is hostile: no `unsafe`, no panics, every
count, offset and size checked. A damaged structure is an `Err`, never a silent gap. A limit of
ours is `ForensicError::limit_exceeded`, never a format error or `other`.

## Sources

Formats come from [MS-SHLLINK] and the libyal dtformats documentation. Copy no code from
Juntei, kumade or `ys-*` (RPL-1.5).

## Testing

Test fixtures are built by test code (`tests/common/`); there are no dev-dependencies.
`tests/evidence.rs` (ignored) runs the parsers over `FRNSC_SHELL_EVIDENCE`; `fuzz/` is its own
workspace (nightly), with synthetic seeds only. Results of both are in `docs/backlog.md`.

## The gate

```sh
cargo fmt --check && cargo clippy --all-targets --all-features -- -D warnings \
  && cargo test --all-targets --all-features && cargo test --doc \
  && cargo doc --no-deps && cargo deny check
```
