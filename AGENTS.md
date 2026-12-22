# frnsc-shell Agent Guide

## Project Overview

frnsc-shell decodes Windows shell data: shell items and LNK files now, with the `windows.lnk`
`forensic-rs` parser; Jump Lists, format openers and provider hooks are planned. It holds the
ecosystem's only shell item decoder.

**Depends on:** [`forensic-rs`](https://github.com/ForensicRS/forensic-rs) 0.14 and
[`frnsc-ole`](https://github.com/ForensicRS/frnsc-ole) 0.1. Add no other dependency.

## Review discipline

Apply the `forensic-rs-tool-review` skill (copied into `.claude/skills/`) to every change here.

## Module structure

- `src/item.rs`: `ShellItem` and friends, `parse_shell_item`, known folders, FAT times.
- `src/idlist.rs`: `parse_id_list` (ITEMIDLIST walk) and `push_segment` (path joining).
- `src/lnk/`: `parse_link` and `ShellLink`: `header.rs`, `linkinfo.rs`, `strings.rs`,
  `extra.rs` (extra data blocks), `target.rs` (target choice, anomalies).
- `src/jumplist/`: `destlist.rs` (the `DestList` stream), `automatic.rs`
  (`*.automaticDestinations-ms`, over `frnsc_ole::OleFile`), `custom.rs`
  (`*.customDestinations-ms`, with a signature search where the structure breaks).
- `src/parser/`: `find.rs` (which files a parser reads), `record.rs` (shared record fields),
  `lnk.rs` (`windows.lnk`).

## Error handling

Use `ForensicResult<T>`/`ForensicError`. Input is hostile: no `unsafe`, no panics, every
count, offset and size checked. A damaged structure is an `Err`, never a silent gap.

## Sources

Formats come from [MS-SHLLINK] and the libyal dtformats documentation. Copy no code from
Juntei, kumade or `ys-*` (RPL-1.5).

## Testing

Test fixtures are built by test code (`tests/common/`); there are no dev-dependencies.

## The gate

```sh
cargo fmt --check && cargo clippy --all-targets --all-features -- -D warnings \
  && cargo test --all-targets --all-features && cargo test --doc \
  && cargo doc --no-deps && cargo deny check
```
