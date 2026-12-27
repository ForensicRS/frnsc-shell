# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Shell item decoder (`parse_shell_item`, `ShellItem`, `FileEntry`, `NetworkLocation`,
  `ArchiveEntry`), moved from `frnsc-winreg-activity`. `ShellItem::is_absolute` is now public.
- ID lists: `parse_id_list` (`IdList`, at most `MAX_ID_LIST_ITEMS` = 256 items; a bad item does
  not hide the others) and `push_segment` for path joining.
- Shell links: `parse_link` reads the header, ID list, LinkInfo and strings of a `.lnk`
  (`ShellLink`, at most `MAX_LNK_SIZE` = 16 MiB) and `is_link_header` recognises one. A damaged
  structure keeps what was read and is listed in `ShellLink::errors`. Offsets into a structure's
  own header, undersized declared sizes, `LinkInfo` strings over 32767 characters and bytes after
  the ID list terminator are reported too. The strings of one `LinkInfo` are read from no more
  bytes than it has: offsets that share bytes are reported as a limit.
- Shell link extra data (`ExtraData`, at most `MAX_EXTRA_BLOCKS` = 256 blocks): tracker
  (`Tracker::mac_address` for version 1 GUIDs), environment, icon environment, Darwin and known
  folder blocks; others are kept as signature and size. `ShellLink::size` now covers the extra
  data and the terminal block. Wrongly sized, cut or repeated blocks and a missing terminal
  block are reported.
- `ShellLink::target` (and which source it came from, `PathSource`), `ShellLink::anomalies`
  (`LnkAnomaly`) and `has_trailing_data`.
- Automatic destinations Jump Lists: `parse_destlist` (`DestList` versions 1, 3 and 4) and
  `parse_automatic` (at most `MAX_JUMPLIST_SIZE` = 64 MiB and `MAX_JUMPLIST_ENTRIES` = 100,000
  entries), which pairs each entry with its link (or says why there is none, `NoLink`), keeps links that have
  no entry and says whether `DestList` was read in full. Unreadable,
  oddly named or repeated streams and entry numbers, and streams that share sectors, are reported.
  A compound file with more than 2 storages is refused. Library users can allow more with
  `parse_automatic_with_max_storages`, or `with_max_storages` on `JumpListParserFactory` and
  `JumpListHook`, at a cost in memory; the format opener keeps the default.
- Custom destinations Jump Lists: `parse_custom` (`CustomDestinations`: categories and their
  links). Where the structure breaks, or data follows the last category, links are found by
  their header signature and marked `carved`; a carved link with no end before the next header is
  read again in full, up to a per-file budget. Category names are cut to 260 characters; cut or
  invalid UTF-16 names, a non-zero third header field and link headers inside other links are
  reported.
- Both Jump List readers keep at most `MAX_JUMPLIST_ITEMS` = 200,000 shell items and link
  errors per file, then stop reading links and report the limit.
- `windows.lnk` parser (`LnkParserFactory`, fields `LNK_FIELDS`): one record per `.lnk` on the
  source, or under the folders (`with_folders`) and in the files (`with_files`) given. Files at
  the locations of `WindowsUserRecentFiles` and `WindowsStartupFolders` are labelled with them.
- Both parsers declare the ForensicArtifacts definitions they read as requirements, so they can
  be planned. Those are what a plan can lock (Recent, Startup and the normal Jump List places),
  not the limit of an ordinary run.
- `windows.jumplists` parser (`JumpListParserFactory`, fields `JUMPLIST_FIELDS`): one record per
  Jump List entry, with `@timestamp` from the `DestList` last access. An entry with no usable
  link target takes the `DestList` path; `lnk.anomalies` gains `missing_link`, `unreadable_link`,
  `repeated_entry` and, when `DestList` was read in full, `orphan_link`; custom entries have
  `jumplist.category` and `jumplist.category_type`; categories of unknown kind are an error;
  carved links have `jumplist.found_by = "signature"`. Files at the locations of
  `WindowsUserAutomaticDestinationsJumpLists` and `WindowsUserCustomDestinationsJumpLists` are
  labelled with them.

- Format openers (`LnkFormatFactory`, `AutomaticDestinationsFormatFactory`,
  `CustomDestinationsFormatFactory`): a link is a `StructuredObject` with the parsers' link fields
  as attributes, a Jump List one with a child link per entry. What could not be read is in
  `lnk.errors` or `jumplist.errors` (at most 100 lines, then a count of the rest), `DestList`
  entries with no stream included. Probes go by content; the automatic destinations one reads only
  the header and the directory, and takes a compound file only when these hold what a Jump List
  does and nothing else, so that a `DestList` added to a document does not hide it from the
  openers of its own format. Files are read within the format's
  limit and the resolver's `materialize_in_memory_limit`: with the default limits, a Jump List over
  32 MiB is not mounted as an object (`windows.jumplists` reads up to 64 MiB). The automatic
  destinations opener is `frnsc-jumplist-automatic-destinations`.
- Provider hooks (`LnkHook`, `JumpListHook`): `[lnk]` below a link lists its fields,
  `[jumplist]` below a Jump List its entries, with `jumplist.errors` when part of it could not be
  read. They read through the filesystem given to them, which must be the provider's own. The error
  for a file that cannot be decoded says why; one for a file that cannot be read does not.
- Every limit of this crate is an error of kind `LimitExceeded`. The parsers report a link's limits
  apart from its damage, and name the stream or entry in every error about one.
- The structs and enums of links and Jump Lists are `#[non_exhaustive]` (`ShellItem` and its
  structs are not).
- `CustomEntry::offset` and `CustomEntry::len`, the bytes a link was read from.

### Fixed

- A known category with identifier `0xFFFFFFFF` is no longer reported as one of unknown kind. It
  was seen in 17 custom destinations lists of an evidence run, always without entries; its meaning
  is undocumented and it is treated as harmless by inference.
- `parse_shell_item` no longer panics on a buffer of two bytes whose declared size is larger
  (e.g. `40 00`): it returns a corrupted-format error. The only behaviour change from the
  decoder as moved.
