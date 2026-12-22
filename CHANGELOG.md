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
  structure keeps what was read and is listed in `ShellLink::errors`. Extra data blocks are not
  read yet. Offsets into a structure's own header, undersized declared sizes, `LinkInfo` strings
  over 32767 characters and bytes after the ID list terminator are reported too.

### Fixed

- `parse_shell_item` no longer panics on a buffer of two bytes whose declared size is larger
  (e.g. `40 00`): it returns a corrupted-format error. The only behaviour change from the
  decoder as moved.
