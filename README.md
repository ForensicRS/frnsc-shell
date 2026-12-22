# frnsc-shell

Windows shell data: shell items, the building block of ShellBags, shortcuts (`.lnk`) and Jump
Lists. Pure Rust, no Windows APIs.

**Implements:** no `forensic-rs` trait yet. LNK and Jump List parsers
(`ArtifactParserFactory`), format openers (`FormatFactory`) and provider hooks are planned.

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

## Testing

Fixtures are built by test code; the repository holds no evidence.

## License

MIT
