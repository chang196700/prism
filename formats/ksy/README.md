# Kaitai Struct read compatibility set

The ten unmodified files here come from [kaitai-io/kaitai_struct_formats at 41667e5](https://github.com/kaitai-io/kaitai_struct_formats/tree/41667e5bf0ba10a454e20f2f059aa1750f4c9a7f). Each file carries its own `meta.license: CC0-1.0` and upstream attribution. See [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/). Preserve the original bytes, authors and notices on update.

| Entry | Additional files in the closure |
| --- | --- |
| `executable/elf.ksy` | Self-contained |
| `image/png.ksy` | `exif` and `icc_4` |
| `network/ipv4_packet.ksy` | `protocol_body`, `ipv6_packet`, `icmp_packet`, `udp_datagram` and `tcp_segment`. The network graph includes cycles. |
| `network/tcp_segment.ksy` | Self-contained |

Run `shasum -a 256 -c SHA256SUMS` here, or `sha256sum -c SHA256SUMS` on Linux. The input checksums differ from Prism's schema fingerprints, which identify entire dependency sets. The [test entry](../icc-types-test.ksy) exercises otherwise unused ICC definitions. It is separate from the imported sources.

The [compatibility test](../../crates/prism/tests/coverage.rs) executes these files directly and can run with the embedded catalog disabled. Its [witness list](../../fixtures/ksy/witnesses.tsv) records declaration and decision outcomes. See [coverage scope](../../docs/schemas.md) for the four unreachable guards, interpretation limits and the upgrade procedure.
