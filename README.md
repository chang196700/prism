# Prism · 棱镜

[简体中文](README.zh-CN.md) · [CLI and TUI](docs/cli.md) · [Write a layout](docs/layout.md) · [Rust and C](docs/development.md) · [Architecture](docs/architecture.md)

Prism 0.4 inspects regular files and memory buffers. Navigate fields and their original bytes, check structure and compare inputs. The terminal UI and command line use one in-process Rust SDK on Linux, macOS and Windows.

**The executable runs by itself.** The [catalog](formats/manifest.toml) selects versioned [Prism DSL layouts](formats/) compiled into read-only data during the build. These layouts define the probes, fields, constraints and links. All 30 entries run on one bounded interpreter, including on `no_std` targets without a heap. The full executable also includes four original Kaitai Struct descriptions and their recursive imports.

## Run

[Download the latest release](https://github.com/chang196700/prism/releases/latest) · [Verify your download](docs/releases.md) · [GitHub Actions](https://github.com/chang196700/prism/actions/workflows/release.yml)

With a binary archive, extract the files and run `./prism` or `.\prism.exe`. To build from this checkout, use Rust 1.88 or later.

```sh
cargo build --locked --release
./target/release/prism formats
./target/release/prism hex "01 03 00 00 00 0A C5 CD" -f modbus-rtu
./target/release/prism get samples/header64le.elf header.entry
./target/release/prism get samples/universal.macho 'slices[1].header.architecture'
./target/release/prism inspect samples/header64.pe
./target/release/prism get samples/dns.pcapng 'blocks[2].dns.answers[0].name'
./target/release/prism inspect samples/ipv4-tcp.bin -f ipv4 -o json
./target/release/prism tui samples/split.png
```

The three queries print `4198400`, `"arm64"` and `"example.org"`. The TUI starts with a format list even for a single match. Press `Enter` to open the highlighted format or `Esc` to browse raw bytes. In the viewer, press `?` for help, `Tab` to move between fields and bytes, `i` to switch between English and Simplified Chinese, and `q` to exit. Use `--lang zh-CN` for Chinese command output. To install locally, run `cargo install --locked --path crates/prism-cli`.

## Choose a description

| Embedded layout | Read and validate |
| --- | --- |
| [elf](formats/elf.prism) | 32/64-bit files, both byte orders, bounds, extended counts, program and section headers, section names |
| [mach-o](formats/mach-o.prism) | [32/64-bit images and universal files](docs/mach-o.md), both byte orders, slices, load commands, segments, sections and a symbol preview |
| [png](formats/png.prism) | IHDR, chunk order, CRC-32 and discontiguous IDAT ranges |
| `pe`, `wasm` | Windows PE32/PE32+ sections, imports and exports. WebAssembly sections, function signatures, names and byte ranges |
| `zip`, `gzip`, `tar` | ZIP64 and local records, gzip headers and trailers, TAR member paths and checksums. No extraction |
| `jpeg`, `bmp`, `gif`, `webp`, `wav` | Dimensions, tables, frame and chunk boundaries, sample rate, PCM alignment |
| `pcap`, `pcapng` | Stored captures, interface metadata, timestamps, nested layers and packet-level diagnostics |
| `ethernet`, `arp`, `ipv4`, `ipv6`, `tcp`, `udp`, `icmp`, `icmpv6`, `dns` | VLANs, extension headers, checksums where context permits, DNS names and compressed references |
| `modbus-rtu`, `modbus-tcp` | One RTU frame or MBAP message, function fields, lengths, response context and RTU CRC-16 |
| `uf2`, `dtb`, `uimage` | Firmware blocks, device tree nodes and properties, U-Boot legacy images and CRCs |
| `json` | Syntax, UTF-8, surrogate pairs, duplicate keys and exact number tokens |

[Format guide](docs/formats.md) covers samples, field paths, preview limits and validation depth. Only the 18 layouts with distinctive signatures participate in detection. Bare network messages, both Modbus layouts and JSON require `-f ID`. Pass numeric layout options with an explicit format, e.g. `prism inspect samples/dns.pcap -f pcap --param decode_packets=0`.

The CLI opens a unique match. With multiple matches it lists each `--format ID`. With no match it asks for a format or schema. Both cases exit with code 5. The TUI lists matches first and keeps every other choice available. Type a name or use Page Up and Page Down. Pass `-f ID` or `--schema` to skip the list.

`--schema @ksy/elf`, `@ksy/png`, `@ksy/ipv4` and `@ksy/tcp` select the original [KSY definitions](formats/ksy/README.md) with their own field names and checks. Explicit local descriptions work from any directory.

```sh
./target/release/prism schema @ksy/ipv4
./target/release/prism get samples/header64le.elf header.entry_point --schema @ksy/elf
./target/release/prism hex "50 52 00 02 41 42" --schema samples/record.prism
./target/release/prism validate samples/frame.bin --schema samples/frame.ksy --rules samples/frame.rules
```

`inspect` preserves partial results. `validate` requires completed checks. Versioned JSON and NDJSON go to stdout, diagnostics and progress to stderr. File reads are paged. Keep inputs unchanged until inspection finishes. This release is static and read-only. Streaming, stdin input, editing, GUI and background sessions remain outside its scope.

## Build profiles and verification

```sh
cargo build --locked -p prism-cli --no-default-features
cargo build --locked -p prism-formats --no-default-features --features modbus
cargo run --locked -p prism --no-default-features --features schema --example custom
cargo test --locked --workspace --all-features
python3 tools/test_catalog.py
python3 tools/check_formats.py target/release/prism
```

[Add a format](formats/README.md) · [KSY compatibility](docs/schemas.md) · [Design decisions](docs/adr/README.md) · [Verification](docs/verification.md) · [Dependencies](docs/dependencies.md)

Prism source is provided under [MIT](LICENSE). The bundled KSY files retain their own CC0 notices.
