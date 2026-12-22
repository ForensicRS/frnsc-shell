# frnsc-shell

Windows shell data: shell items, the building block of ShellBags, shortcuts (`.lnk`) and Jump
Lists. Pure Rust, no Windows APIs.

**Implements:** `ArtifactParserFactory` for shortcuts (`windows.lnk`). Both kinds of Jump
List can be read (`parse_automatic`, `parse_custom`); the Jump List parser, format openers
(`FormatFactory`) and provider hooks are planned.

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

## Testing

Fixtures are built by test code; the repository holds no evidence.

## License

MIT
